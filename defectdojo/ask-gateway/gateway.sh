#!/usr/bin/env bash
# The AI service of Ask VulnAgent in your Azure, for the DefectDojo servers of all your customers.
#
#   ./gateway.sh setup --name NAME --organization "COMPANY LTD" --country GR [--industry technology]
#                      [--group GROUP] [--location swedencentral] [--capacity 200]
#                                     # make the model and the gateway; run it again to change them
#   ./gateway.sh customer NAME USD    # a key for this customer's server and its budget each month
#   ./gateway.sh list                 # the customers and their budgets
#   ./gateway.sh newkey NAME          # replace a key, for example after a leak
#   ./gateway.sh remove NAME          # this customer's server can't ask any more
#
# Run it in Azure Cloud Shell, or on a computer with the Azure CLI (2.75 or later), jq and curl,
# after "az login". It needs the role Owner on the subscription or on the resource group. It
# changes nothing outside the resource group. What it costs: README.md.
#
# "setup" deploys an Anthropic model, which accepts Anthropic's terms in the Azure Marketplace for
# the company that you name.
set -euo pipefail

usage() { sed -n '4,11p' "$0" | sed 's/^# *//'; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }

COMMAND=${1:-}; [ $# -eq 0 ] || shift
case "$COMMAND" in
    setup|customer|list|newkey|remove) ;;
    ""|-h|--help) usage; exit 0 ;;
    *) echo "unknown command: $COMMAND" >&2; usage >&2; exit 2 ;;
esac

HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
SAVED=$HERE/gateway.env   # what "setup" was given; no secrets, but it isn't for the repository
KEYS=$HERE/keys
API=2026-11-01
NAME=""; GROUP=""; LOCATION=swedencentral; ORGANIZATION=""; COUNTRY=""; INDUSTRY=technology; CAPACITY=200
MODEL=claude-sonnet-5-6; MODEL_VERSION=2
if [ -f "$SAVED" ]; then
    while IFS='=' read -r key value; do
        case "$key" in NAME|GROUP|LOCATION|ORGANIZATION|COUNTRY|INDUSTRY|CAPACITY|MODEL|MODEL_VERSION) printf -v "$key" '%s' "$value" ;; esac
    done < "$SAVED"
fi

for tool in az jq curl; do command -v "$tool" >/dev/null || die "$tool is missing"; done

customer_name() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ ]] || die "a customer's name has 3 to 63 small letters, digits and -"; }

if [ "$COMMAND" = setup ]; then
    while [ $# -gt 0 ]; do
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in
            --name) NAME=$2 ;;
            --group) GROUP=$2 ;;
            --location) LOCATION=$2 ;;
            --organization) ORGANIZATION=$2 ;;
            --country) COUNTRY=$2 ;;
            --industry) INDUSTRY=$2 ;;
            --capacity) CAPACITY=$2 ;;
            --model) MODEL=$2 ;;
            --model-version) MODEL_VERSION=$2 ;;
            *) die "unknown option: $1" ;;
        esac
        shift 2
    done
    [[ "$NAME" =~ ^[a-z0-9][a-z0-9-]{1,22}[a-z0-9]$ ]] || die "--name: 3 to 24 small letters, digits and -"
    [ -n "$ORGANIZATION" ] || die "--organization: the legal name of the company that uses the model"
    [[ "$COUNTRY" =~ ^[A-Z]{2}$ ]] || die "--country: two capital letters, for example GR"
    [[ "$CAPACITY" =~ ^[1-9][0-9]*$ ]] || die "--capacity: thousands of tokens each minute"
    GROUP=${GROUP:-$NAME}
fi
[ -n "$NAME" ] || die "run ./gateway.sh setup first"
export AZURE_DEFAULTS_GROUP=$GROUP   # for "az aigateway", without changing your own settings

SUBSCRIPTION=$(az account show --query id -o tsv 2>/dev/null) || die "sign in first: az login"
GATEWAY_ID=/subscriptions/$SUBSCRIPTION/resourceGroups/$GROUP/providers/Microsoft.ApiManagement/aigateways/$NAME
PROVIDER=${MODEL//./-}   # the import below registers the model's account under this name, anew for each model

# The customers as they are in Azure: [{"name": "customer-a", "monthlyUsd": 50}]
customers() {
    local alias name found=""
    for name in ask-vulnagent ask-veltrix; do   # the second: a gateway from before January 2027, until the next change
        if alias=$(az rest --method get --url "$GATEWAY_ID/workspaces/default/aliases/$name?api-version=$API" 2>&1); then found=yes; break; fi
        case "$alias" in *NotFound*|*"Not Found"*) continue ;; esac
        printf '%s\n' "$alias" >&2   # never go on with an empty list after another error: it would remove all budgets
        return 1
    done
    [ -n "$found" ] || { echo '[]'; return 0; }
    jq -ce '[.properties.policies[] | select(.type == "costLimit") | (.overrides // [])[]
             | {name: (.apiKeyResourceId | split("/") | last), monthlyUsd: .amount}]' <<<"$alias"
}

apply_customers() { # apply_customers JSON
    az deployment group create --resource-group "$GROUP" --name ask-vulnagent-customers --template-file "$HERE/customers.bicep" \
        --parameters name="$NAME" provider="$PROVIDER" model="$REGISTERED" customers="$1" --output none
}

# The name under which the import registered the model: a dot in a model's name becomes a "-"
registered() {
    REGISTERED=$(az rest --method get --url "$GATEWAY_ID/workspaces/default/modelProviders/$PROVIDER/models?api-version=$API" \
        | jq -r --arg model "$MODEL" '[.value[] | select(.properties.deployment.modelName == $model) | .name][0] // empty')
    [ -n "$REGISTERED" ] || die "$MODEL isn't registered in the gateway: run ./gateway.sh setup again"
}

address() {
    local host
    host=$(az aigateway show --name "$NAME" --query properties.frontend.defaultHostname -o tsv)
    [ -n "$host" ] || die "the gateway has no address yet: try again in a few minutes"
    echo "https://$host/default/models/anthropic/v1/messages"
}

delete_key() { az rest --method delete --url "$GATEWAY_ID/apiKeys/$1?api-version=$API" --headers "If-Match=*" --output none; }

write_key() { # write_key CUSTOMER: into a file that only you can read, never on the screen
    mkdir -p "$KEYS"; chmod 700 "$KEYS"
    (umask 077; az aigateway api-key list-secrets --gateway-name "$NAME" --name "$1" --query primaryKey -o tsv > "$KEYS/$1.key")
    [ -s "$KEYS/$1.key" ] || die "Azure gave no key for $1"
}

# One short question with this customer's key, as the server will ask it
try_key() { # try_key CUSTOMER URL
    local code="" i reply
    for i in 1 2 3 4 5 6; do   # new roles, keys and budgets need a minute or two
        # the key goes in on standard input: on the command line, "ps" would show it
        reply=$(printf 'header = "Authorization: Bearer %s"\n' "$(cat "$KEYS/$1.key")" | curl -sS -K - -m 60 -w '\n%{http_code}' \
            -H 'content-type: application/json' -H 'anthropic-version: 2023-06-01' "$2" \
            -d '{"model":"ask-vulnagent","max_tokens":1000,"messages":[{"role":"user","content":"This is a connection test. Answer with the word OK."}]}' || true)
        code=${reply##*$'\n'}
        [ "$code" != 200 ] || { echo "The model answered with this key."; return 0; }
        [ "$i" = 6 ] || { echo "   not ready yet ($code), trying again in 30 seconds"; sleep "${WAIT:-30}"; }
    done
    printf "WARNING: the model doesn't answer with this key yet. The last answer was %s:\n%s\n" "$code" "${reply:0:600}" >&2
    return 1
}

next_steps() { # next_steps CUSTOMER URL
    cat <<EOF2

On this customer's DefectDojo server (copy the file there first, and delete both copies afterwards):

  sudo /opt/defectdojo/ask.sh --url $2 --key-file $1.key

The key is in $KEYS/$1.key
EOF2
}

case "$COMMAND" in
    setup)
        say "Azure subscription: $(az account show --query name -o tsv), resource group: $GROUP, region: $LOCATION"
        if ! az aigateway version >/dev/null 2>&1; then
            die "the Azure CLI has no \"aigateway\" yet. Install Microsoft's extension, then run this again:
  curl -fsSL https://aka.ms/aigateway-cli-install | sh"
        fi
        for provider in Microsoft.ApiManagement Microsoft.CognitiveServices Microsoft.OperationalInsights Microsoft.Insights Microsoft.MarketplaceOrdering; do
            az provider register --namespace "$provider" --wait --output none
        done
        [ "$(az group exists --name "$GROUP")" = true ] || az group create --name "$GROUP" --location "$LOCATION" --output none
        say "Making the model and the gateway (some minutes)"
        az deployment group create --resource-group "$GROUP" --name ask-vulnagent --template-file "$HERE/main.bicep" --output none \
            --parameters name="$NAME" location="$LOCATION" modelName="$MODEL" modelVersion="$MODEL_VERSION" capacity="$CAPACITY" \
            organizationName="$ORGANIZATION" countryCode="$COUNTRY" industry="$INDUSTRY"
        for key in NAME GROUP LOCATION ORGANIZATION COUNTRY INDUSTRY CAPACITY MODEL MODEL_VERSION; do echo "$key=${!key}"; done > "$SAVED"
        say "Connecting them"
        # registers the model and gives the gateway's identity the role "Foundry User" on the model's account
        if ! az rest --method get --url "$GATEWAY_ID/workspaces/default/modelProviders/$PROVIDER/models?api-version=$API" 2>/dev/null \
                | jq -e --arg model "$MODEL" 'any(.value[]; .properties.deployment.modelName == $model)' >/dev/null; then
            az aigateway model-provider create --gateway-name "$NAME" --name "$PROVIDER" --output none \
                --foundry-resource-id "/subscriptions/$SUBSCRIPTION/resourceGroups/$GROUP/providers/Microsoft.CognitiveServices/accounts/$NAME-models"
        fi
        registered
        now=$(customers) || die "can't read the customers"
        apply_customers "$now"
        say "Ready. Now add the first customer: ./gateway.sh customer NAME USD" ;;
    customer)
        [ $# -eq 2 ] || die "use: ./gateway.sh customer NAME USD"
        customer_name "$1"; [[ "$2" =~ ^[1-9][0-9]{0,5}$ ]] || die "the budget is a number of US dollars, without cents"
        registered
        now=$(customers) || die "can't read the customers"
        if ! az rest --method get --url "$GATEWAY_ID/apiKeys/$1?api-version=$API" >/dev/null 2>&1; then
            az aigateway api-key create --gateway-name "$NAME" --name "$1" --display-name "$1" --output none
        fi
        apply_customers "$(jq -c --arg name "$1" --argjson usd "$2" 'map(select(.name != $name)) + [{name: $name, monthlyUsd: $usd}]' <<<"$now")"
        write_key "$1"; url=$(address)
        echo "$1 has a budget of $2 US dollars each month."
        try_key "$1" "$url" || true
        next_steps "$1" "$url" ;;
    list)
        now=$(customers) || die "can't read the customers"
        jq -r 'if length == 0 then "No customers yet." else sort_by(.name)[] | "\(.name)\t\(.monthlyUsd) US dollars each month" end' <<<"$now" ;;
    newkey)
        [ $# -eq 1 ] || die "use: ./gateway.sh newkey NAME"
        customer_name "$1"
        now=$(customers) || die "can't read the customers"
        jq -e --arg name "$1" 'any(.[]; .name == $name)' <<<"$now" >/dev/null || die "there is no customer $1: ./gateway.sh list"
        delete_key "$1"
        az aigateway api-key create --gateway-name "$NAME" --name "$1" --display-name "$1" --output none
        write_key "$1"; url=$(address)
        echo "The old key of $1 doesn't work any more."
        try_key "$1" "$url" || true
        next_steps "$1" "$url" ;;
    remove)
        [ $# -eq 1 ] || die "use: ./gateway.sh remove NAME"
        customer_name "$1"; registered
        now=$(customers) || die "can't read the customers"
        # the key first: from then on the server can't ask, whatever happens to the rest
        if az rest --method get --url "$GATEWAY_ID/apiKeys/$1?api-version=$API" >/dev/null 2>&1; then
            delete_key "$1"
        fi
        apply_customers "$(jq -c --arg name "$1" 'map(select(.name != $name))' <<<"$now")"
        rm -f "${KEYS:?}/${1:?}.key"
        echo "$1 is removed. On its server, also run: sudo /opt/defectdojo/ask.sh --off" ;;
esac
