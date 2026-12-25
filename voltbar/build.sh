set -e
T=$HOME/android-tools
JAVAC=$T/jdkroot/usr/lib/jvm/java-11-openjdk-amd64/bin/javac
export LD_LIBRARY_PATH=/usr/lib/jvm/java-11-openjdk-amd64/lib/jli:/usr/lib/jvm/java-11-openjdk-amd64/lib
AJ=$T/sdk/platforms/android-28/android.jar
BT=$T/sdk/build-tools/28.0.3
rm -rf build && mkdir -p build/classes
$JAVAC -source 1.8 -target 1.8 -nowarn -bootclasspath $AJ -d build/classes $(find src -name '*.java')
$BT/d8 --min-api 26 --lib $AJ --output build build/classes/org/kalrkloss/voltbar/*.class
$BT/aapt2 link -o build/base.apk --manifest AndroidManifest.xml -I $AJ --min-sdk-version 26 --target-sdk-version 28
(cd build && zip -q -j base.apk classes.dex)
$BT/zipalign -f 4 build/base.apk build/aligned.apk
if [ ! -f key.pk8 ]; then
  openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -nodes -days 10000 -subj "/CN=VoltBar" 2>/dev/null
  openssl pkcs8 -topk8 -inform PEM -outform DER -in key.pem -out key.pk8 -nocrypt
  openssl x509 -inform PEM -outform DER -in cert.pem -out cert.der
fi
$BT/apksigner sign --key key.pk8 --cert cert.der --out voltbar.apk build/aligned.apk
echo BUILT
