#!/usr/bin/env bash
#
# Build with gcov instrumentation, run the test suite, and produce a line
# coverage report (Cobertura XML plus an HTML details tree). Requires gcov
# (GCC/Clang) and gcovr (https://gcovr.com) for the reports. Reports are
# written under the build directory so CI can upload or publish them.
#
# The privileged loopback integration test is enabled best-effort: if the
# capture capabilities can be granted to the test binary (root, or passwordless
# sudo plus setcap) it runs and contributes coverage; otherwise CTest reports
# it as skipped and the report covers the unit tests only.
#
# Usage: scripts/coverage.sh [build-dir]
set -euo pipefail

build_dir="${1:-build/coverage}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cmake -S "$repo_root" -B "$repo_root/$build_dir" \
    -DCMAKE_BUILD_TYPE=Debug \
    -DBUILD_TESTING=ON \
    -DPCAP_IFACE_MGR_BUILD_TESTS=ON \
    -DPCAP_IFACE_MGR_ENABLE_COVERAGE=ON
cmake --build "$repo_root/$build_dir" --parallel

# Run everything except the privileged loopback integration test first.
ctest --test-dir "$repo_root/$build_dir" --output-on-failure -E loopback

# Grant CAP_NET_RAW/CAP_NET_ADMIN to the loopback test binary when possible so
# it runs as this user (the .gcda files stay writable for gcovr). Without the
# capabilities the test reports itself as skipped (SKIP_RETURN_CODE 77).
loopback_bin="$repo_root/$build_dir/tests/pcap_iface_mgr_loopback_tests"
if [ "$(id -u)" -eq 0 ]; then
    ip link set lo up 2>/dev/null || true
elif command -v setcap >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    sudo -n ip link set lo up 2>/dev/null || true
    if sudo -n setcap cap_net_raw,cap_net_admin+eip "$loopback_bin"; then
        echo "granted capture capabilities to $loopback_bin"
    else
        echo "warning: could not set capture capabilities; loopback test may skip" >&2
    fi
else
    echo "note: no root/sudo/setcap; privileged loopback coverage will be skipped" >&2
fi
ctest --test-dir "$repo_root/$build_dir" --output-on-failure -R loopback

if ! command -v gcovr >/dev/null 2>&1; then
    echo "gcovr not found; skipping coverage report" >&2
    exit 0
fi

# Newer gcov releases can emit negative branch counts and unresolved working
# directories that gcovr treats as fatal. Pass the matching ignore options when
# the installed gcovr supports them, so older gcovr is unaffected.
gcovr_help="$(gcovr --help 2>&1 || true)"
extra_args=()
if grep -q -- '--gcov-ignore-parse-errors' <<<"$gcovr_help"; then
    extra_args+=(--gcov-ignore-parse-errors=negative_hits.warn_once_per_file)
fi
if grep -q -- '--gcov-ignore-errors' <<<"$gcovr_help"; then
    extra_args+=(--gcov-ignore-errors=no_working_dir_found)
fi

report_args=(
    --root "$repo_root"
    --object-directory "$repo_root/$build_dir"
    --filter 'src/'
    "${extra_args[@]}"
)

html_dir="$repo_root/$build_dir/coverage-html"
mkdir -p "$html_dir"

gcovr "${report_args[@]}" \
    --xml-pretty \
    --output "$repo_root/$build_dir/coverage.xml"
gcovr "${report_args[@]}" \
    --html-details \
    --output "$html_dir/index.html"

summary="$(gcovr "${report_args[@]}" --print-summary)"
printf '%s\n' "$summary"

# Surface the summary on the GitHub Actions run page when running in CI.
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## Line coverage"
        echo
        echo '```'
        printf '%s\n' "$summary"
        echo '```'
    } >> "$GITHUB_STEP_SUMMARY"
fi
