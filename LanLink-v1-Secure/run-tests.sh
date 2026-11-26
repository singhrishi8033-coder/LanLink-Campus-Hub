#!/usr/bin/env bash
# LanLink v1.1 - compile src+test into out-test/ and run every suite; non-zero exit if any fails.
cd "$(dirname "$0")"
rm -rf out-test && mkdir -p out-test
find src test -name '*.java' > out-test/sources.txt
if ! javac -encoding UTF-8 -d out-test @out-test/sources.txt; then
  echo "COMPILATION FAILED"; exit 1
fi
rm -f out-test/sources.txt
SUITES="com.lanlink.security.CoreSecurityTest com.lanlink.service.FileServiceSecurityTest com.lanlink.service.ConcurrencyAndDoSTest com.lanlink.net.HttpSecurityTest"
overall=0; summary=""
for s in $SUITES; do
  echo; echo "=== $s ==="
  if java -cp out-test "$s"; then summary+="PASS  $s"$'\n'; else summary+="FAIL  $s"$'\n'; overall=1; fi
done
if command -v node >/dev/null 2>&1; then
  echo; echo "=== web theme validation (node) ==="
  if node test/web/themes.test.js; then summary+="PASS  web/themes.test.js"$'\n'; else summary+="FAIL  web/themes.test.js"$'\n'; overall=1; fi
else
  summary+="SKIP  web/themes.test.js (node not installed)"$'\n'
fi
echo; echo "================ SUMMARY ================"
printf "%s" "$summary"
[ $overall -eq 0 ] && echo "ALL SUITES PASSED" || echo "SOME SUITES FAILED"
exit $overall
