{
  pkgs ? import (builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/0239e8531fa85b5e6c75eb4bac462c20a9aae230.tar.gz";
    sha256 = "03y9fkwbr071xms0n4g41c34s508g1w8d3vy61v2g73jjb8nfry9";
  }) { },
}:

let
  jdk = pkgs.jdk25;
  maven = pkgs.maven.override { jdk_headless = jdk; };
  # Match the SDK revision and archive checksum used by CI.
  sdkArchive = pkgs.fetchurl {
    url = "https://github.com/martinpaljak/oracle_javacard_sdks/archive/6a75ec0d6913db236d354f154df7dbc9573d976d.tar.gz";
    sha256 = "067dc8b7d87130baf02fc57e1e8d5aa531d0a57830039ea82933e421e209f486";
  };
  sdk = pkgs.runCommand "javacard-sdk-3.0.5-u4" {
    nativeBuildInputs = [ pkgs.gnutar pkgs.gzip ];
  } ''
    mkdir source
    tar -xzf ${sdkArchive} -C source --strip-components=1
    cp -R source/jc305u4_kit "$out"
    test -f "$out/lib/api_classic.jar"
  '';
  mavenWrapper = pkgs.writeShellScriptBin "mvn" ''
    exec ${maven}/bin/mvn \
      -Djava.compiler.main.path=${pkgs.jdk8}/bin/javac \
      -Djavacard.sdk.path=${sdk} \
      "$@"
  '';
in
pkgs.mkShell {
  packages = [
    jdk
    mavenWrapper
    pkgs.grype
    pkgs.gnupg
  ];

  JAVA_HOME = "${jdk}";
  # Keep JDK 8 off PATH: only the applet compiler should use it.
  JAVA_HOME_8 = "${pkgs.jdk8}";
  JAVACARD_SDK_PATH = "${sdk}";

  shellHook = ''
    apiJar="$HOME/.m2/repository/com/oracle/javacard/api-classic/3.0.5/api-classic-3.0.5.jar"
    if [ ! -f "$apiJar" ]; then
      echo "Installing JavaCard API 3.0.5 into the default local Maven repository..."
      (
        # install-file needs no project. Run from the SDK directory so Maven
        # does not read our project POM or resolve its parent. The subshell
        # keeps the development shell's working directory unchanged.
        cd "${sdk}" || exit "$?"
        ${maven}/bin/mvn --batch-mode --no-transfer-progress \
          org.apache.maven.plugins:maven-install-plugin:3.2.0:install-file \
          -Dmaven.repo.local="$HOME/.m2/repository" \
          -Dfile="${sdk}/lib/api_classic.jar" \
          -DgroupId=com.oracle.javacard -DartifactId=api-classic \
          -Dversion=3.0.5 -Dpackaging=jar -DgeneratePom=true
      ) || {
          status=$?
          echo "JavaCard API installation failed; retry before building." >&2
          return "$status"
        }
    fi
  '';
}
