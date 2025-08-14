#!/bin/bash
set -e

echo "===== 1. Cài NVM & Node.js ====="
export NVM_DIR="$HOME/.nvm"

# Cài NVM nếu chưa có
if [ ! -d "$NVM_DIR" ]; then
    curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.0/install.sh | bash
fi

# Load NVM ngay lập tức trong script
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"

# Cài Node.js
nvm install 18
nvm use 18

echo "===== 2. Cài Java JDK 17 ====="
sudo apt-get update -y
sudo apt-get install -y openjdk-17-jdk unzip wget

echo "===== 3. Cài Android SDK ====="
ANDROID_SDK_ROOT="$HOME/android-sdk"
mkdir -p "$ANDROID_SDK_ROOT"
cd "$ANDROID_SDK_ROOT"

if [ ! -d "cmdline-tools" ]; then
    wget https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -O cmdline-tools.zip
    mkdir -p cmdline-tools
    unzip -o cmdline-tools.zip -d cmdline-tools
    mv cmdline-tools/cmdline-tools cmdline-tools/latest
    rm cmdline-tools.zip
fi

export PATH=$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:$ANDROID_SDK_ROOT/platform-tools:$PATH

echo "===== 4. Chấp nhận license và cài build tools ====="
yes | sdkmanager --licenses
sdkmanager "platform-tools" "platforms;android-36" "build-tools;36.0.0" "ndk;27.1.12297006"

echo "===== 5. Thiết lập biến môi trường ====="
{
  echo "export ANDROID_SDK_ROOT=$ANDROID_SDK_ROOT"
  echo "export PATH=\$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:\$ANDROID_SDK_ROOT/platform-tools:\$PATH"
  echo "export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64"
  echo "export NVM_DIR=\$HOME/.nvm"
  echo "[ -s \"\$NVM_DIR/nvm.sh\" ] && . \"\$NVM_DIR/nvm.sh\""
} >> ~/.bashrc
source ~/.bashrc

echo "===== 6. Cài dependencies Node ====="
cd /workspaces/4AQKKC/golikeApp
npm install

echo "===== 7. Clean và build Android ====="
cd android
./gradlew clean
./gradlew assembleRelease

echo "✅ Hoàn tất! File APK nằm tại: android/app/build/outputs/apk/release/"
