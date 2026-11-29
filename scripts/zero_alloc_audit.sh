#!/usr/bin/env bash
# ============================================================================
# qasync Zero-Alloc, Zero-Float, Zero-Purple, Bit-Exact FASM & AArch64 Audit
# ============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

FASM_BIN="${FASM:-/Users/peterlodri/.local/bin/fasm}"
if [[ ! -x "$FASM_BIN" ]]; then
    if command -v fasm >/dev/null 2>&1; then
        FASM_BIN="$(command -v fasm)"
    else
        echo "[FAIL] FASM binary not found at $FASM_BIN and not in PATH" >&2
        exit 1
    fi
fi

TMP_AUDIT="$(mktemp -d /tmp/qasync_zero_alloc_audit.XXXXXX)"
trap 'rm -rf "$TMP_AUDIT"' EXIT

echo "========================================================================"
echo " qasync Security Hardening & Zero-Alloc Audit"
echo " Repo : $REPO_ROOT"
echo " FASM : $FASM_BIN"
echo " Tmp  : $TMP_AUDIT (auto-cleaned on EXIT)"
echo "========================================================================"

# ----------------------------------------------------------------------------
# Gate 1: cargo tree --no-default-features -> ZERO alloc, std, or external crates
# ----------------------------------------------------------------------------
echo ""
echo "[Gate 1] Verifying zero-dependency #![no_std] cargo tree..."
ALLOWED_CRATES='^(qasync|qasync-toc|qasync-wire|qasync-squad) v[0-9]+\.[0-9]+\.[0-9]+ \(.*/crates/(qasync|qasync-toc|qasync-wire|qasync-squad)\)$'

for pkg in qasync qasync-toc qasync-wire qasync-squad; do
    tree_out="$(cargo tree -p "$pkg" --no-default-features --prefix none)"
    echo "  $pkg:"
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        echo "    $line"
        if echo "$line" | grep -qE '(^|[^A-Za-z0-9_-])(alloc|std)([^A-Za-z0-9_-]|$)'; then
            echo "[FAIL] Gate 1: forbidden alloc/std dependency in $pkg: $line" >&2
            exit 1
        fi
        if ! echo "$line" | grep -qE "$ALLOWED_CRATES"; then
            echo "[FAIL] Gate 1: unexpected external dependency in $pkg: $line" >&2
            exit 1
        fi
    done <<< "$tree_out"
done
echo "[PASS] Gate 1: all 4 crates have ZERO alloc, ZERO std, ZERO external crates."

# ----------------------------------------------------------------------------
# Gate 2: Static grep across crates/*/src/ for forbidden patterns
# ----------------------------------------------------------------------------
echo ""
echo "[Gate 2] Scanning crates/*/src/ for forbidden Command / f32 / f64 / purple..."
if hits_code="$(grep -rnE '(^|[^A-Za-z0-9_])(std::process::Command|f32|f64)([^A-Za-z0-9_]|$)' crates/*/src/)"; then
    echo "[FAIL] Gate 2: forbidden Command/float token found in crates/*/src/:" >&2
    echo "$hits_code" >&2
    exit 1
fi

hits_purple="$(grep -rni 'purple' crates/*/src/ | grep -viE 'contains\("purple"\)|^[^:]+:[0-9]+:[[:space:]]*//.*(zero|no)[-_[:space:]]+purple' || true)"
if [[ -n "$hits_purple" ]]; then
    echo "[FAIL] Gate 2: forbidden 'purple' token found in crates/*/src/:" >&2
    echo "$hits_purple" >&2
    exit 1
fi
echo "[PASS] Gate 2: zero std::process::Command, zero f32/f64, zero purple violations."

# ----------------------------------------------------------------------------
# Gate 3: Assemble ALL 4 FASM capsules (Pass-1 == Pass-2, combined <= 2048 B)
# ----------------------------------------------------------------------------
echo ""
echo "[Gate 3] Assembling 4 x86_64 FASM capsules (Pass-1 == Pass-2, total <= 2048 B)..."
FASM_CAPSULES=(
    "crates/qasync/asm/qasync_switch_x86_64.fasm"
    "crates/qasync-wire/asm/qasync_wire_netsec_x86_64.fasm"
    "crates/qasync-squad/asm/qasync_tarpit_x86_64.fasm"
    "crates/qasync-wire/asm/trident_tcss_x86_64.fasm"
)

total_fasm_bytes=0
for cap in "${FASM_CAPSULES[@]}"; do
    if [[ ! -f "$cap" ]]; then
        echo "[FAIL] Gate 3: missing FASM capsule: $cap" >&2
        exit 1
    fi
    base="$(basename "$cap" .fasm)"
    p1="$TMP_AUDIT/${base}.pass1.bin"
    p2="$TMP_AUDIT/${base}.pass2.bin"
    "$FASM_BIN" "$cap" "$p1" >/dev/null
    "$FASM_BIN" "$cap" "$p2" >/dev/null
    if ! cmp -s "$p1" "$p2"; then
        echo "[FAIL] Gate 3: non-deterministic assembly (Pass-1 != Pass-2) for $cap" >&2
        exit 1
    fi
    sz="$(wc -c < "$p1" | tr -d '[:space:]')"
    total_fasm_bytes=$((total_fasm_bytes + sz))
    echo "  OK  $base.fasm -> ${sz} bytes (Pass-1 == Pass-2)"
done

echo "  Combined FASM capsule size: ${total_fasm_bytes} / 2048 bytes"
if (( total_fasm_bytes > 2048 )); then
    echo "[FAIL] Gate 3: combined FASM capsule size (${total_fasm_bytes} B) exceeds 2048 B budget!" >&2
    exit 1
fi
echo "[PASS] Gate 3: all 4 FASM capsules bit-identical across passes & <= 2048 B."

# ----------------------------------------------------------------------------
# Gate 4: Negative FASM compile-time enforcement tests (TCSS_GUARD & TCSS_UI)
# ----------------------------------------------------------------------------
echo ""
echo "[Gate 4] Running negative FASM compile-time enforcement tests..."

# 4(a): Attempting to flip a `!important` locked lane via tcss_cascade_guarded8
NEG_GUARD="$TMP_AUDIT/neg_guard_violation.fasm"
cp "crates/qasync-wire/asm/trident_tcss_x86_64.fasm" "$NEG_GUARD"
cat >> "$NEG_GUARD" <<'EOF'

tcss_cascade_guarded8 neg_guard_override, \
    1, 0, -1, 0, 0, 1, -1, 0, \
    -1, T_KEEP, 0, 1, T_KEEP, T_KEEP, T_KEEP, T_KEEP, \
    1, T_FREE, T_FREE, T_FREE, T_FREE, T_FREE, -1, T_FREE
EOF

set +e
guard_out="$("$FASM_BIN" "$NEG_GUARD" "$TMP_AUDIT/neg_guard.bin" 2>&1)"
guard_rc=$?
set -e
if (( guard_rc == 0 )) || ! echo "$guard_out" | grep -q "TCSS_GUARD_VIOLATION"; then
    echo "[FAIL] Gate 4(a): expected non-zero exit with TCSS_GUARD_VIOLATION (rc=$guard_rc)" >&2
    echo "$guard_out" >&2
    exit 1
fi
echo "  OK  4(a) !important override rejected at assemble time (rc=$guard_rc, TCSS_GUARD_VIOLATION)"

# 4(b): Passing purple RGB 0x800080 into tcss_ui_box64
NEG_PURPLE="$TMP_AUDIT/neg_purple_violation.fasm"
cp "crates/qasync-wire/asm/trident_tcss_x86_64.fasm" "$NEG_PURPLE"
cat >> "$NEG_PURPLE" <<'EOF'

tcss_ui_box64 neg_purple_box, 0, 0, 64, 64, 0x800080, 0x4ECDC4, 0x2ECC71, 0x00000001
EOF

set +e
purple_out="$("$FASM_BIN" "$NEG_PURPLE" "$TMP_AUDIT/neg_purple.bin" 2>&1)"
purple_rc=$?
set -e
if (( purple_rc == 0 )) || ! echo "$purple_out" | grep -q "TCSS_UI_VIOLATION"; then
    echo "[FAIL] Gate 4(b): expected non-zero exit with TCSS_UI_VIOLATION (rc=$purple_rc)" >&2
    echo "$purple_out" >&2
    exit 1
fi
echo "  OK  4(b) purple 0x800080 rejected at assemble time (rc=$purple_rc, TCSS_UI_VIOLATION)"
echo "[PASS] Gate 4: compile-time TCSS_GUARD_VIOLATION and TCSS_UI_VIOLATION enforced."

# ----------------------------------------------------------------------------
# Gate 5: Compile ALL AArch64 .S capsules in crates/*/asm/*.S with clang -c
# ----------------------------------------------------------------------------
echo ""
echo "[Gate 5] Compiling all AArch64 .S capsules with clang -c..."
shopt -s nullglob
AA64_FILES=(crates/*/asm/*.S)
shopt -u nullglob

if (( ${#AA64_FILES[@]} == 0 )); then
    echo "[FAIL] Gate 5: no AArch64 .S capsules found in crates/*/asm/*.S" >&2
    exit 1
fi

CLANG_TARGET_FLAGS=()
HOST_ARCH="$(uname -m)"
if [[ "$HOST_ARCH" != "arm64" && "$HOST_ARCH" != "aarch64" ]]; then
    CLANG_TARGET_FLAGS+=(--target=aarch64-unknown-none)
fi

for sfile in "${AA64_FILES[@]}"; do
    base="$(basename "$sfile" .S)"
    obj="$TMP_AUDIT/${base}.o"
    clang "${CLANG_TARGET_FLAGS[@]}" -c "$sfile" -o "$obj"
    objsz="$(wc -c < "$obj" | tr -d '[:space:]')"
    echo "  OK  $sfile -> ${objsz} B object"
done
echo "[PASS] Gate 5: all ${#AA64_FILES[@]} AArch64 .S capsule(s) compiled cleanly."

# ----------------------------------------------------------------------------
# Gate 6: Bare-metal cross-checks (aarch64-unknown-none, x86_64-unknown-none) & tests
# ----------------------------------------------------------------------------
echo ""
echo "[Gate 6] Running bare-metal cargo check (aarch64 & x86_64) + cargo test --workspace..."
RUSTFLAGS="" cargo check --workspace --target aarch64-unknown-none --config 'build.rustflags=[]'
RUSTFLAGS="" cargo check --workspace --target x86_64-unknown-none --config 'build.rustflags=[]'
cargo test --workspace
echo "[PASS] Gate 6: bare-metal cross-checks and full workspace tests passed."

echo ""
echo "========================================================================"
echo " ALL 6 ZERO-ALLOC SECURITY AUDIT GATES PASSED!"
echo "========================================================================"
