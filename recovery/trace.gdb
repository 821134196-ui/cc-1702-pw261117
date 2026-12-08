# trace.gdb — field-recovery trace for .task-inputs/diagnostic-04.elf
#
# The binary publishes one fully-formed record into the `state` block at
# 0x4a5b20 and then calls checkpoint() — a bare `ret` at 0x401950 that exists
# purely as an observation marker. We break there and dump the record before
# the program overwrites/wipes it. A second breakpoint just before the final
# puts() (0x40178b) captures the wiped at-exit workspace and the generated
# value pool as evidence.
#
# state layout (15 x int32 @ 0x4a5b20):
#   [0]  kind   always 4
#   [1]  phase  1 = sample dispatched, 2 = batch closed / workspace wiped
#   [2]  batch  batch the sample was dispatched to (READ, never assumed)
#   [3]  pos    entry order within the batch (0-based)
#   [4]  idx    global sample index (0-based)
#   [5]  cnt    dispatch: entries so far in this batch (pos+1); close: fixed 3
#   [6..14]     value window: current batch's observed values, zero-padded
#
# values pool (9 x int32 @ 0x4a5b60): 9 values generated up front from
# getrandom(); only the first 5 (no-arg run) or 6 (arg run) are dispatched.
#
# Usage (local GDB):
#   gdb -q -batch -x trace.gdb --args <elf>          # short final batch
#   gdb -q -batch -x trace.gdb --args <elf> 1        # both batches full
#
# Usage (QEMU + GDB remote):
#   qemu-x86_64 -g 17654 <elf> [arg] &
#   gdb -q -batch -ex 'set $use_remote=1' -x trace.gdb <elf>
#
# Output lines (machine-readable):
#   REC  <kind> <phase> <batch> <pos> <idx> <cnt> <v0> ... <v8>   per checkpoint
#   EXIT <kind> <phase> <batch> <pos> <idx> <cnt> <v0> ... <v8>   at-exit state
#   POOL <v0> ... <v8>                                            generated pool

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

if $_isvoid($use_remote)
  set $use_remote = 0
end
if $use_remote == 0
  run
else
  target remote :17654
  cont
end

quit
