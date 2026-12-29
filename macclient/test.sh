#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/SwiftCache
for part in Lease Service; do
    clang -fobjc-arc -framework Foundation -framework SystemConfiguration "macclient/${part}Test.m" -o "build/${part}Test"
    codesign --options runtime -fs - "build/${part}Test"
    MP_TEST_CDHASH=$(codesign -dvvv "build/${part}Test" 2>&1 | awk -F= '/^CDHash=/{print $2}') "build/${part}Test"
done
for part in Traffic NetworkMonitor TUNPreferences SessionRecords ConnectionState GroupPreferences InvitationScanner; do
    swiftc -module-cache-path "$PWD/build/SwiftCache" "macclient/$part.swift" "macclient/${part}Test.swift" -o "build/${part}Test"
    "build/${part}Test"
done
swiftc -module-cache-path "$PWD/build/SwiftCache" macclient/{Traffic,OutletMonitor,TUNController,TUNPreferences,GroupPreferences,SessionRecords,ConnectionState,NetworkMonitor,RecoveryTest}.swift -o build/RecoveryTest
swiftc -module-cache-path "$PWD/build/SwiftCache" macclient/{Traffic,OutletMonitor,SessionRecords,OutletMonitorTest}.swift -o build/OutletMonitorTest
build/OutletMonitorTest
suite="local.multipassport.recovery.$(uuidgen)"
build/RecoveryTest "$suite" fail
build/RecoveryTest "$suite" restart
