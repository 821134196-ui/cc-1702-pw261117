#!/usr/bin/env bash
# collect.sh — bounded-output collector for diagnostic-04.elf sample recovery.
#
# Traces the program's checkpoint() marker under GDB and recovers, for every
# sample: the batch it was dispatched to, its entry order within that batch,
# and its observed value. Batch attribution is READ from the program's own
# state block (state[2] @ 0x4a5b28) at each checkpoint — never guessed from
# the batch count or the sample index.
#
# Output bound: stdout is hard-capped at 64 KiB (65536 bytes) per run.
# Diagnostics go to stderr and are likewise tiny.
#
# usage: collect.sh [ELF] [PROGRAM_ARG]
#   ELF          path to diagnostic-04.elf
#                (default: ../.task-inputs/diagnostic-04.elf relative to this script)
#   PROGRAM_ARG  optional first positional argument passed to the program.
#                Omit for the short-final-batch run; pass 1 for two full batches.
#
# exit status: 0 = recovery complete, all consistency checks passed
#              1 = trace failed or consistency check mismatch
#              66 = ELF not found, 127 = gdb not found

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ELF="${1:-$HERE/../.task-inputs/diagnostic-04.elf}"
PROG_ARG="${2-}"
CAP=65536   # 64 KiB hard output bound

command -v gdb >/dev/null 2>&1 || { echo "collect.sh: gdb not found" >&2; exit 127; }
[ -x "$ELF" ] || { echo "collect.sh: ELF not found or not executable: $ELF" >&2; exit 66; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/collect.gdb" <<'GDB'
set pagination off
set confirm off
break checkpoint
commands
  silent
  printf "REC %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", \
    *(int*)0x4a5b20, *(int*)0x4a5b24, *(int*)0x4a5b28, *(int*)0x4a5b2c, \
    *(int*)0x4a5b30, *(int*)0x4a5b34, *(int*)0x4a5b38, *(int*)0x4a5b3c, \
    *(int*)0x4a5b40, *(int*)0x4a5b44, *(int*)0x4a5b48, *(int*)0x4a5b4c, \
    *(int*)0x4a5b50, *(int*)0x4a5b54, *(int*)0x4a5b58
  cont
end
break *0x40178b
commands
  silent
  printf "EXIT %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", \
    *(int*)0x4a5b20, *(int*)0x4a5b24, *(int*)0x4a5b28, *(int*)0x4a5b2c, \
    *(int*)0x4a5b30, *(int*)0x4a5b34, *(int*)0x4a5b38, *(int*)0x4a5b3c, \
    *(int*)0x4a5b40, *(int*)0x4a5b44, *(int*)0x4a5b48, *(int*)0x4a5b4c, \
    *(int*)0x4a5b50, *(int*)0x4a5b54, *(int*)0x4a5b58
  printf "POOL %d %d %d %d %d %d %d %d %d\n", \
    *(int*)0x4a5b60, *(int*)0x4a5b64, *(int*)0x4a5b68, *(int*)0x4a5b6c, \
    *(int*)0x4a5b70, *(int*)0x4a5b74, *(int*)0x4a5b78, *(int*)0x4a5b7c, \
    *(int*)0x4a5b80
  cont
end
run
quit
GDB

if [ -n "$PROG_ARG" ]; then
  gdb -q -batch -x "$WORK/collect.gdb" --args "$ELF" "$PROG_ARG" \
      > "$WORK/raw" 2> "$WORK/gdb.err" || GDB_RC=$?
else
  gdb -q -batch -x "$WORK/collect.gdb" --args "$ELF" \
      > "$WORK/raw" 2> "$WORK/gdb.err" || GDB_RC=$?
fi
if [ "${GDB_RC:-0}" -ne 0 ]; then
  echo "collect.sh: gdb trace failed (rc=$GDB_RC)" >&2
  head -c 2048 "$WORK/gdb.err" >&2
  exit 1
fi

awk -v elf="$ELF" -v arg="$PROG_ARG" '
BEGIN { ns=0; nb=0; nclose=0; ok=1; poolseen=0; exitseen=0 }
/^REC / {
  kind=$2; phase=$3; batch=$4; pos=$5; idx=$6; cnt=$7
  # observed values sit in fields 8..16 (slots 0..8); zero slot = empty
  if (phase == 1) {
    val = $(8+pos)
    s_idx[ns]=idx; s_batch[ns]=batch; s_pos[ns]=pos; s_val[ns]=val; ns++
    if (cnt != pos+1) { printf "MISMATCH idx=%d: cnt=%d, expected pos+1=%d\n", idx, cnt, pos+1; ok=0 }
    if (idx != ns-1)  { printf "MISMATCH idx=%d: out-of-sequence (expected %d)\n", idx, ns-1; ok=0 }
    if (val < 100 || val > 999) { printf "MISMATCH idx=%d: value %d outside [100,999]\n", idx, val; ok=0 }
    for (i=0; i<pos; i++)   if ($(8+i) == 0) { printf "MISMATCH idx=%d: slot %d empty mid-batch\n", idx, i; ok=0 }
    for (i=pos+1; i<9; i++) if ($(8+i) != 0) { printf "MISMATCH idx=%d: slot %d=%d not yet wiped/empty\n", idx, i, $(8+i); ok=0 }
    if (!(batch in seen_batch)) { seen_batch[batch]=1; border[nb]=batch; nb++ }
    bsize[batch]++
    bval[batch, bsize[batch]] = val
    lastbatch = batch
  } else if (phase == 2) {
    wiped=1
    for (i=0; i<9; i++) if ($(8+i) != 0) wiped=0
    c_batch[nclose]=batch; c_size[nclose]=pos+1; c_wiped[nclose]=wiped; nclose++
    if (batch != lastbatch) { printf "MISMATCH close: batch=%d but last dispatch was batch=%d\n", batch, lastbatch; ok=0 }
    if (!wiped) { printf "MISMATCH close batch=%d: workspace not fully wiped\n", batch; ok=0 }
  } else {
    printf "MISMATCH: unknown phase=%d\n", phase; ok=0
  }
  next
}
/^EXIT / {
  exitseen=1
  for (i=0; i<9; i++) if ($(8+i) != 0) { printf "MISMATCH at-exit: window slot %d=%d not wiped\n", i, $(8+i); ok=0 }
  next
}
/^POOL / { poolseen=1; for (i=0; i<9; i++) pool[i]=$(2+i); next }
END {
  if (ns == 0) { printf "MISMATCH: no samples observed (program made no checkpoint; bad argument?)\n"; ok=0 }
  if (arg == "") mode="no-arg (expect short final batch)"; else mode="arg \x27" arg "\x27"
  printf "collector: %s\nmode: %s\n", elf, mode
  print "== samples (batch / entry order / value, read from state block) =="
  for (j=0; j<ns; j++)
    printf "sample idx=%d batch=%d order=%d value=%d\n", s_idx[j], s_batch[j], s_pos[j], s_val[j]
  print "== batch closes (workspace wiped before exit) =="
  for (j=0; j<nclose; j++)
    printf "close batch=%d size=%d wiped=%s\n", c_batch[j], c_size[j], c_wiped[j] ? "verified" : "FAILED"
  print "== batch summary =="
  full=0; short=0
  for (j=0; j<nb; j++) {
    b=border[j]; list=""
    for (k=1; k<=bsize[b]; k++) list = list (k>1?",":"") bval[b,k]
    cls = (bsize[b]==3) ? "full" : "short"
    if (bsize[b]==3) full++; else short++
    printf "batch %d: size=%d values=%s [%s]%s\n", b, bsize[b], list, cls, (j==nb-1 && bsize[b]<3) ? "  <- short final batch" : ""
  }
  if (poolseen) {
    poolok=1
    for (j=0; j<ns; j++) if (pool[j] != s_val[j]) poolok=0
    pl=""
    for (i=0; i<9; i++) pl = pl (i?" ":"") pool[i]
    printf "generated pool (9): %s\ndispatched: %d of 9; pool cross-check: %s\n", pl, ns, poolok ? "OK" : "MISMATCH"
    if (!poolok) ok=0
  }
  printf "at-exit workspace: %s\n", exitseen ? "wiped (all-zero, verified)" : "NOT OBSERVED"
  printf "batches: %d (%d full, %d short); samples: %d; closes: %d\n", nb, full, short, ns, nclose
  printf "checks: %s\n", ok ? "OK" : "FAILED"
  exit (ok ? 0 : 1)
}
' "$WORK/raw" > "$WORK/out" || AWK_RC=$?

# Hard output bound: never emit more than CAP bytes on stdout.
size=$(stat -c %s "$WORK/out")
head -c "$CAP" "$WORK/out"
if [ "$size" -gt "$CAP" ]; then
  echo "" >&2
  echo "collect.sh: output truncated to $CAP bytes (full report was $size bytes)" >&2
fi
exit "${AWK_RC:-0}"
