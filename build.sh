#!/usr/bin/env bash
set -e

BUILD_DIR=build

export PICO_SDK_PATH=/home/hari/tools/pico/pico-sdk

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
cmake -DPICO_PLATFORM=rp2350 -DPICO_BOARD=pico2 -DCMAKE_EXPORT_COMPILE_COMMANDS=ON ..
make -j"$(nproc)"
