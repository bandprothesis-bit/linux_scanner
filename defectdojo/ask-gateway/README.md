# The AI service of Ask VulnAgent

*Ask VulnAgent* is a page in DefectDojo where administrators ask questions about their machines and vulnerabilities ([server/README.md](../server/README.md#ask-vulnagent)). The answers come from a Claude model in your Azure. This folder makes that model and one gateway in front of it, for the DefectDojo servers of all your customers.

```
customer A's DefectDojo ──key A──┐
customer B's DefectDojo ──key B──┤ HTTPS   Azure AI Gateway ──own identity──> Claude in Microsoft Foundry
customer C's DefectDojo ──key C──┘         (your Azure: key, budget and usage of each customer)
```

- Each customer's server has **its own key**. You can replace or remove one without touching the others.
- Each key has **a budget for each month**. When it is used up, that customer's page says so, and the others go on.
- No server has a key of the model. There is none: the gateway uses the model with its own identity in Azure.
- The servers ask for the model `ask-vulnagent`. To move all customers to another model, change it here once.
- The gateway looks nothing up in DefectDojo, and customers' servers never reach each other through it.

## What you need

- An Azure subscription that is paid by invoice or card. Claude can't be deployed on free trial, student, credit-only and Cloud Solution Provider (CSP) subscriptions ([Microsoft's list](https://learn.microsoft.com/azure/foundry/foundry-models/how-to/use-foundry-models-claude#subscription-type-and-region-support)).
- The role **Owner** on the subscription, or on a resource group that you made for this.
- Azure Cloud Shell (Bash), or the Azure CLI 2.75 or later with `jq` and `curl`.

## Set it up

1. Get this folder and sign in:

```bash
git clone -b defectdojo https://github.com/bandprothesis-bit/linux_scanner.git
```

```bash
cd linux_scanner/defectdojo/ask-gateway
```

```bash
az login
```

2. Install Microsoft's extension for the gateway:

```bash
curl -fsSL https://aka.ms/aigateway-cli-install | sh
```

3. Make the model and the gateway. `--name` must be free in all of Azure. `--organization` is the legal name of your company and `--country` its country: Anthropic asks for both, and this command accepts [Anthropic's terms](https://www.anthropic.com/legal/commercial-terms) for that company.

```bash
./gateway.sh setup --name YOUR-NAME --organization "YOUR COMPANY" --country GR
```

4. Add a customer, with a budget in US dollars for each month:

```bash
./gateway.sh customer customer-a 50
```

It writes the key to `keys/customer-a.key`, asks the model a test question with it, and shows the command for step 5.

5. Copy the key file to that customer's DefectDojo server and run the command there. Then delete both copies of the file.

```bash
sudo /opt/defectdojo/ask.sh --url https://ADDRESS/default/models/anthropic/v1/messages --key-file customer-a.key
```

Repeat steps 4 and 5 for each customer. The server must be allowed out to that address on port 443, directly or through a proxy (`--proxy`).

## Daily operation

| To | Run |
|---|---|
| See the customers and their budgets | `./gateway.sh list` |
| Change a budget | `./gateway.sh customer customer-a 100` |
| Replace a key, for example after a leak | `./gateway.sh newkey customer-a`, then `ask.sh` on that server |
| End a customer's access | `./gateway.sh remove customer-a` |
| Allow more tokens each minute | `./gateway.sh setup --capacity 400` |
| Use another model for all customers | `./gateway.sh setup --model NAME --model-version 2` |
| See who used how much | Azure portal, Application Insights `YOUR-NAME-usage` |
| See the questions themselves | only on the customer's own server: *Configuration → Ask VulnAgent → All questions and answers* |

The script remembers its settings in `gateway.env`. The customers and budgets are in Azure, so you can also run it from another computer: run `setup` with the same values there first.

**A gateway made in December 2026** has the model under the name `ask-veltrix`. Run `./gateway.sh setup` once more: it adds the name `ask-vulnagent` with the same customers and budgets. Then run `sudo /opt/defectdojo/ask.sh --model ask-vulnagent` on each server, with its address and key. Until then the server goes on with the old name and the budget it had.

## What it costs

Prices of December 2026, in US dollars. Check them before you make offers to customers: [Azure AI Gateway](https://techcommunity.microsoft.com/blog/integrationsonazureblog/azure-ai-gateway-is-now-generally-available-ship-faster-stay-in-control/4572644), [Claude in Foundry](https://learn.microsoft.com/azure/foundry/foundry-models/concepts/claude-models-billing).

- **The model** (Claude Sonnet 5.6): $2 for a million tokens read, $10 for a million written, $0.10 for a million read again from the cache. A question of 4 steps that reads 60,000 tokens and writes 3,000 costs at most about 15 cents, usually less because of the cache.
- **The gateway:** the first 10,000 requests each month are free. Above that it costs **$500 for each month**, up to 10 million requests. Billing starts on January 1, 2027. A question needs about 3 to 5 requests, so about 2,000 to 3,000 questions each month, for all customers together, stay free.
- **Usage figures:** Log Analytics charges by the gigabyte. These are only numbers, so they stay small.

The budget is Azure's own estimate of the cost, counted for each key. It can be passed by a little, because a request that has started is finished. Also set a budget with an alert on the resource group in *Cost Management*. A second limit is on each server: questions for each person and for all together, each day.

If one customer wants its own Azure, run this folder there, or give `ask.sh` the address and key of a Claude deployment directly (`https://NAME.services.ai.azure.com/anthropic/v1/messages`, `--model` with the name of the deployment).

## Where the data goes

- A question and what is looked up for it (machine names, software and versions, vulnerabilities, settings) go from the customer's server to your gateway and from there to the model. Nothing is sent without a question.
- The gateway is in Sweden by default. The model is deployed as *Global Standard*: Azure may process a question **in any region, also outside the EU**.
- The gateway keeps numbers (time, key, tokens), not the texts: `payloadCapture` is off in `customers.bicep`. What Microsoft and Anthropic keep is in [Microsoft's description](https://learn.microsoft.com/azure/foundry/foundry-models/concepts/claude-models-hosting-comparison).
- You process this data for your customers. Put it in your data processing agreement with each of them before you switch it on there.

A key opens the whole gateway, not only this model. So use this gateway for nothing else.

## Files

- `main.bicep`: the model, the gateway and the place for the usage figures.
- `customers.bicep`: the budgets, the limit of requests each minute, and the name `ask-vulnagent`.
- `gateway.sh`: deploys both, and makes and removes the keys. `keys/` and `gateway.env` stay on your computer.

The templates are checked with Microsoft's Bicep compiler and the script against a stand-in for Azure. They have not run in a real subscription yet.
