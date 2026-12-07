#!/bin/sh

APP_HOME=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || exit 1
CLASSPATH=$APP_HOME/gradle/wrapper/gradle-wrapper.jar

if [ -n "${JAVA_HOME:-}" ]; then
  JAVACMD=$JAVA_HOME/bin/java
else
  JAVACMD=$(command -v java) || exit 1
fi

if [ ! -x "$JAVACMD" ]; then
  echo "error: Java executable not found: $JAVACMD" >&2
  exit 1
fi

exec "$JAVACMD" \
  "-Dorg.gradle.appname=gradlew" \
  -classpath "$CLASSPATH" \
  org.gradle.wrapper.GradleWrapperMain \
  "$@"
