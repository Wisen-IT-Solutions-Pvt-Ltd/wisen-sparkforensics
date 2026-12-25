#!/usr/bin/env sh
# Build the test-only Hadoop filesystem shim for local Spark on Windows without winutils.exe.
# Needs a JDK (javac, jar) and an installed PySpark (its jars provide the Hadoop classes).
# Usage: sh tools/winfs/build.sh  ->  tools/winfs/nopermfs.jar
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
JARS="$(python -c 'import os, pyspark; print(os.path.join(os.path.dirname(pyspark.__file__), "jars"))')"
SEP=":"; case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) SEP=";";; esac
CP=$(ls "$JARS"/hadoop-client-api-*.jar "$JARS"/hadoop-client-runtime-*.jar | tr '\n' "$SEP")
rm -rf "$HERE/classes" && mkdir -p "$HERE/classes"
javac --release 17 -cp "$CP" -d "$HERE/classes" "$HERE"/wso/testing/*.java
jar cf "$HERE/nopermfs.jar" -C "$HERE/classes" .
echo "built $HERE/nopermfs.jar"
