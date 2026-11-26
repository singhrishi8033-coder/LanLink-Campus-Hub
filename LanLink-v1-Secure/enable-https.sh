#!/usr/bin/env bash
# LanLink v1.1 - create a self-signed TLS keystore with a RANDOM password and register it in lanlink.properties.
# Usage: ./enable-https.sh [LAN_IP]
set -euo pipefail
cd "$(dirname "$0")"
PROPS="lanlink.properties"
KS="lanlink.p12"
CER="lanlink-cert.cer"

command -v keytool >/dev/null || { echo "keytool not found - install a JDK first."; exit 1; }

IP="${1:-}"
if [ -z "$IP" ]; then
  IP="$( (hostname -I 2>/dev/null | awk '{print $1}') || true)"
fi
if [ -z "$IP" ] && command -v ipconfig >/dev/null 2>&1; then
  IP="$(ipconfig getifaddr en0 2>/dev/null || true)"
fi
SAN="dns:localhost,ip:127.0.0.1"
if [ -n "$IP" ]; then SAN="$SAN,ip:$IP"; else echo "WARNING: could not detect LAN IP; pass it: ./enable-https.sh 192.168.x.x"; fi

if command -v openssl >/dev/null 2>&1; then
  PASS="$(openssl rand -hex 16)"
else
  PASS="$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
fi
[ "${#PASS}" -ge 24 ] || { echo "Could not generate a strong password."; exit 1; }

if [ -f "$KS" ]; then
  mv "$KS" "$KS.bak.$(date +%s)"
  echo "Existing keystore backed up."
fi

echo "[LanLink v1.1] Generating PKCS12 TLS certificate ($KS) with SAN: $SAN"
export LANLINK_KS_PASS="$PASS"   # passed via environment so it never appears in the process list
keytool -genkeypair -alias lanlink -keyalg RSA -keysize 2048 -storetype PKCS12 \
  -keystore "$KS" -validity 365 -storepass:env LANLINK_KS_PASS -keypass:env LANLINK_KS_PASS \
  -dname "CN=LanLink-Campus-Hub, OU=CSE, O=University, L=Bhopal, ST=MP, C=IN" \
  -ext "san=$SAN" -ext "bc=ca:false" -ext "eku=serverAuth"
rm -f "$CER"
keytool -exportcert -alias lanlink -keystore "$KS" -storepass:env LANLINK_KS_PASS -file "$CER"
FP="$(keytool -list -alias lanlink -keystore "$KS" -storepass:env LANLINK_KS_PASS 2>/dev/null | grep -i 'SHA-256\|SHA256' | head -n1 | sed 's/^[^:]*: *//')"
unset LANLINK_KS_PASS

# Update tls.keystore / tls.password in place; keep every other key.
touch "$PROPS"
TMP="$(mktemp)"
grep -v -E '^[[:space:]]*(tls\.keystore|tls\.password)[[:space:]]*[=:]' "$PROPS" > "$TMP" || true
[ -s "$TMP" ] && [ "$(tail -c1 "$TMP" | wc -l)" -eq 0 ] && echo >> "$TMP"
{ echo "tls.keystore=$KS"; echo "tls.password=$PASS"; } >> "$TMP"
cat "$TMP" > "$PROPS"; rm -f "$TMP"
chmod 600 "$PROPS" "$KS" 2>/dev/null || true

cat <<MSG

Done.
  Keystore    : $KS   (password stored in $PROPS - keep that file private)
  Public cert : $CER  (safe to share)
  SHA-256     : ${FP:-see: keytool -list -keystore $KS}

Next steps
  1. Start the hub with HTTPS:   ./run.sh --https
  2. Open https://${IP:-<laptop-ip>}:8080 (port per lanlink.properties).
  3. Trust the certificate on each device (browsers warn about self-signed certs otherwise):
     Android app : just open the hub - the LanLink app shows this fingerprint; compare it and tap "Trust & pin".
     Android Chrome: send $CER to the phone > Settings > Security > Encryption & credentials > Install a certificate > CA certificate.
     iOS         : AirDrop/open $CER > Settings > Profile Downloaded > Install, then Settings > General > About > Certificate Trust Settings > enable.
     Windows     : double-click $CER > Install Certificate > Local Machine > "Trusted Root Certification Authorities".
  The service worker / installable PWA features only work over HTTPS (or localhost).
MSG
