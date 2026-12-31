#!/bin/sh
# Starts the web server (nginx), and takes a certificate of your own from the page Configuration >
# Server Certificate. docker-compose.yml runs it in the nginx container, as that image's own user.
#
# The certificate that setup.sh made, certs/nginx.crt, always stays. One of your own is served only for
# the names and addresses it contains, so machines that connect with another one see no difference.
# nginx picks by the name that the client asks for (SNI). Clients that connect to an IP address ask for
# none: they get your certificate only if it contains an IP address.
#
# certs/own.state has two words: the certificate in use and the one before, each a number, or - for none.
# Each is a folder certs/own-<number>/ with nginx.crt, nginx.key and names. DefectDojo can't read certs/:
# it leaves a request in BOX, a folder in memory that both containers see, and the key is deleted there
# as soon as it is in certs/. What the page may show (never a key) is put into BOX too.
SSL=${VULNAGENT_SSL:-/etc/nginx/ssl}
BOX=${VULNAGENT_BOX:-/run/vulnagent-certificate}
CONF=${VULNAGENT_CONF:-/etc/nginx/nginx_TLS.conf}
MAP=${VULNAGENT_MAP:-/run/defectdojo/certificates.conf}
NAME='(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]*[a-z0-9])?'

is_id() { case "$1" in ''|*[!0-9a-f]*) return 1 ;; esac; }

# "in use" and "before" from own.state
read_state() {
    ACTIVE=-; BEFORE=-
    [ -f "$SSL/own.state" ] && read -r ACTIVE BEFORE < "$SSL/own.state"
    usable "$ACTIVE" || ACTIVE=-
    usable "$BEFORE" || BEFORE=-
}

# Can nginx use this certificate? Do the two files belong together?
usable() {
    is_id "$1" || return 1
    pair "$SSL/own-$1"
}
pair() {
    [ -s "$1/names" ] && ! grep -qvxE "$NAME|[0-9a-f:]+" "$1/names" || return 1
    p=$(openssl x509 -in "$1/nginx.crt" -noout -pubkey 2>/dev/null) && [ -n "$p" ] || return 1
    [ "$p" = "$(openssl pkey -in "$1/nginx.key" -pubout -passin pass: 2>/dev/null)" ]
}

# Which certificate for which name: a map that nginx looks up at every connection. All as patterns,
# because nginx refuses to start if an exact name is longer than its hash tables allow.
write_map() {
    {
        echo 'map $ssl_server_name $vulnagent_certificate {'
        echo "    default $SSL/nginx;"
        if [ "$ACTIVE" != - ]; then
            own="$SSL/own-$ACTIVE/nginx"
            while read -r n; do
                case "$n" in
                    *:*) ip=1 ;;
                    \*.*) echo "    \"~*^[^.]+$(echo "${n#\*}" | sed 's/\./\\./g')\$\" $own;" ;;
                    *[!0-9.]*) echo "    \"~*^$(echo "$n" | sed 's/\./\\./g')\$\" $own;" ;;
                    *) ip=1 ;;
                esac
            done < "$SSL/own-$ACTIVE/names"
            # no name (an old client, or an IP address), or an IP address in place of a name
            [ -z "${ip:-}" ] || echo "    \"~^([0-9.]*|.*:.*)\$\" $own;"
            ip=
        fi
        echo '}'
    } > "$MAP.new" && mv "$MAP.new" "$MAP"
}

# What the page shows: the certificates without their keys
publish() {
    [ -d "$BOX" ] || return 0
    rm -rf "$BOX/public.new"; mkdir "$BOX/public.new" || return 0
    openssl x509 -in "$SSL/nginx.crt" > "$BOX/public.new/builtin.crt" 2>/dev/null
    for w in "active $ACTIVE" "before $BEFORE"; do
        d="$SSL/own-${w#* }"
        [ "${w#* }" = - ] || { openssl x509 -in "$d/nginx.crt" > "$BOX/public.new/${w% *}.crt"; cp "$d/names" "$BOX/public.new/${w% *}.names"; }
    done
    rm -rf "$BOX/public.old"
    [ ! -d "$BOX/public" ] || mv "$BOX/public" "$BOX/public.old"
    mv "$BOX/public.new" "$BOX/public"
    rm -rf "$BOX/public.old"
}

switch() { # switch IN-USE BEFORE
    echo "$1 $2" > "$SSL/own.state.new" && mv "$SSL/own.state.new" "$SSL/own.state" || return 1
    read_state
    write_map && nginx -c "$CONF" -s reload || return 1
    for d in "$SSL"/own-*; do
        [ ! -d "$d" ] || [ "$d" = "$SSL/own-$ACTIVE" ] || [ "$d" = "$SSL/own-$BEFORE" ] || rm -rf "$d"
    done
}

# One request of the page. Prints what went wrong; the caller answers "ok" if there is nothing.
handle() { # handle FOLDER NUMBER
    [ -w "$SSL" ] || { echo "The folder certs/ on the server can't be written. Run sudo ./setup.sh there."; return; }
    case "$(cat "$1/action")" in
        use)
            # the number is new each time, so nothing in use is touched before switch()
            [ ! -e "$SSL/own-$2" ] && mkdir -m 750 "$SSL/own-$2" \
                && cp "$1/nginx.crt" "$1/names" "$SSL/own-$2/" && (umask 027; cat "$1/nginx.key" > "$SSL/own-$2/nginx.key") \
                || { rm -rf "$SSL/own-$2"; echo "The certificate can't be saved on the server. Is the disk full?"; return; }
            pair "$SSL/own-$2" || { rm -rf "$SSL/own-$2"; echo "The web server can't use this certificate and key."; return; }
            switch "$2" "$ACTIVE" ;;
        back) switch "$BEFORE" "$ACTIVE" ;;        # the two change places
        undo) switch "$BEFORE" - ;;                 # the one in use didn't work: forget it
        none) if [ "$ACTIVE" = - ]; then switch - "$BEFORE"; else switch - "$ACTIVE"; fi ;;
        *) echo "The web server doesn't know this request. Run sudo ./setup.sh on the server."; return ;;
    esac || echo "The web server didn't take the change: sudo docker compose logs --tail 20 nginx"
}

watch() {
    rm -rf "$BOX/work"
    while sleep 1; do
        mv "$BOX/request" "$BOX/work" 2>/dev/null || continue
        id=$(cat "$BOX/work/id" 2>/dev/null)
        if is_id "$id"; then
            read_state
            said=$(handle "$BOX/work" "$id" 2>"$BOX/said")
            [ -z "$(cat "$BOX/said")" ] || cat "$BOX/said" >&2
            rm -rf "$BOX/work" "$BOX/said"
            read_state
            publish
            echo "${said:-ok}" > "$BOX/answer.new" && mv "$BOX/answer.new" "$BOX/answer-$id"
            echo "vulnagent certificate: ${said:-now in use: $ACTIVE}"
        fi
        rm -rf "$BOX/work"
    done
}

[ "${1:-}" != --test ] || return 0   # tests/test_vulnagent_certificate.py loads the functions above

if [ "${USE_TLS:-}" = true ] && [ -d "$BOX" ]; then
    # each of the three lines must be there, or a later version of this image is left as it is
    if [ "$(grep -cE "^http \{\$|^ *ssl_certificate(_key)? $SSL/nginx\.(crt|key);\$" "$CONF")" = 3 ]; then
        sed -i -e "s|^http {\$|&\n  include $MAP;|" \
            -e "s|^\( *ssl_certificate\) $SSL/nginx\.crt;|\1 \$vulnagent_certificate.crt;|" \
            -e "s|^\( *ssl_certificate_key\) $SSL/nginx\.key;|\1 \$vulnagent_certificate.key;|" "$CONF"
    fi
    if grep -q "include $MAP;" "$CONF"; then   # also after a restart of this container
        read_state
        write_map
        publish
        watch &
    else
        echo "vulnagent certificate: this version of DefectDojo's web server has another configuration, so only certs/nginx.crt is used" >&2
    fi
fi
exec /entrypoint-nginx.sh
