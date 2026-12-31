#!/bin/bash
# Fetch OpenTitan and the tools it needs, collect the core's sources and build
# the self test program.
#
#   scripts/prepare.sh
#
# Settings (environment):
#   TPMV_WORK    downloads and generated files (default: build/)
#   RISCV        compiler prefix (default: riscv64-unknown-elf-)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${TPMV_WORK:-$root/build}
riscv=${RISCV:-riscv64-unknown-elf-}
commit=24b64734782a55eccebf9b3ff1ec6f7808be6c1c # OpenTitan, branch earlgrey_1.0.0

mkdir -p "$work/tmp"
work=$(cd "$work" && pwd)
ot=$work/opentitan
export TMPDIR=$work/tmp # the source generators write many temporary files

if [ ! -d "$ot" ]; then
  git init -q "$ot"
  git -C "$ot" remote add origin https://github.com/lowRISC/opentitan
  git -C "$ot" fetch -q --depth 1 origin $commit
  git -C "$ot" checkout -q FETCH_HEAD
fi
if [ "$(git -C "$ot" rev-parse HEAD)" != $commit ]; then
  echo "error: $ot is not at commit $commit" >&2
  exit 1
fi

if [ ! -d "$work/py" ]; then
  python3 -m pip install -q --target "$work/py" setuptools==75.8.0 hjson==3.1.0 \
    mako==1.1.6 pyyaml semantic_version pyelftools tabulate importlib_resources mistletoe \
    https://github.com/lowRISC/edalize/archive/refs/tags/v0.4.0.zip \
    https://github.com/lowRISC/fusesoc/archive/refs/tags/ot-0.5.dev0.zip
fi
export PYTHONPATH=$work/py

# 1. Sources: FuseSoC resolves the OpenTitan blocks into one ordered list
rm -rf "$work/core"
mkdir -p "$work/core" "$work/sw"
cores=$work/core/tpmv
mkdir -p "$cores"
cp "$root/tpmv.core" "$cores/"
ln -s "$root/rtl" "$cores/rtl"
(cd "$work/core" &&
  python3 "$work/py/bin/fusesoc" --cores-root "$ot" --cores-root "$cores" \
    run --target=synth --setup --no-export --build-root "$work/core/out" tpmv:core:tpmv_core)

# 2. Self test: register headers, OTBN program, boot ROM image
for ip in aes csrng edn entropy_src gpio hmac otbn uart; do
  python3 -W ignore "$ot/util/regtool.py" -D -o "$work/sw/${ip}_regs.h" "$ot/hw/ip/$ip/data/$ip.hjson"
done
src=$root/sw/selftest
cd "$work/sw"
RV32_TOOL_AS=$(command -v "${riscv}as") python3 "$ot/hw/ip/otbn/util/otbn_as.py" -o otbn_add.o "$src/otbn_add.s"
"${riscv}objcopy" -O binary -j .text.start otbn_add.o otbn_add.bin
python3 - otbn_add.bin > otbn_add.h <<'EOF'
import struct, sys
data = open(sys.argv[1], "rb").read()
words = struct.unpack(f"<{len(data) // 4}I", data)
print("static const uint32_t otbn_add[] = {%s};" % ", ".join(f"0x{w:08x}" for w in words))
EOF
# OpenTitan's P-256 program, with its constants and the addresses of its variables
export RV32_TOOL_LD=$(command -v "${riscv}ld")
parts=()
for part in run_p256 p256_{a2b,b2a,base,isoncurve,isoncurve_check,isoncurve_proj,shared_key,sign,verify}; do
  RV32_TOOL_AS=$(command -v "${riscv}as") python3 "$ot/hw/ip/otbn/util/otbn_as.py" -o $part.o "$ot/sw/otbn/crypto/$part.s"
  parts+=($part.o)
done
python3 "$ot/hw/ip/otbn/util/otbn_ld.py" -o run_p256.elf "${parts[@]}"
python3 - run_p256.elf > run_p256.h <<'EOF'
import struct, sys
from elftools.elf.elffile import ELFFile
elf = ELFFile(open(sys.argv[1], "rb"))
for section, name in ((".text", "run_p256"), (".data", "run_p256_data")):
    data = elf.get_section_by_name(section).data()
    words = struct.unpack(f"<{len(data) // 4}I", data)
    print(f"static const uint32_t {name}[] = {{%s}};" % ", ".join(f"0x{w:08x}" for w in words))
symbols = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}
assert symbols["_dmem_data_start"] == 0
wanted = "mode ok msg r s x y x_r d0_io d1_io k0_io k1_io".split()
wanted += ["MODE_" + m for m in "SIGN SIGN_CONFIG_K VERIFY BASE_POINT_MULT ARITH_SHARE_SECRET_KEY".split()]
print("enum { %s };" % ", ".join(f"P256_{n} = {symbols[n]:#x}" for n in wanted))
EOF
# Three images: the real one, and two for simulation with fewer passphrase rounds, the
# second also without the P-256 self test
for image in selftest:100000:1 selftest_full:3:1 selftest_sim:3:0; do
IFS=: read -r name rounds p256 <<< "$image"
"${riscv}gcc" -DSTRETCH_ROUNDS="${rounds}u" -DP256_TEST=$p256 -march=rv32imc_zicsr -mabi=ilp32 -Os -Wall -Wextra -Werror -ffreestanding -fno-tree-loop-distribute-patterns -nostdlib -Wl,--build-id=none \
  -T "$src/link.ld" -I. -I"$src" -o $name.elf "$src/crt0.S" "$src/selftest.c" "$src/host.c" "$src/keys.c" "$src/session.c" "$src/sequence.c" "$src/capability.c" "$src/p256.c" "$src/storage.c" "$src/flash.c" "$src/mem.c" -lgcc
"${riscv}objcopy" -O binary $name.elf $name.bin
python3 - $name.bin > $name.vmem <<'EOF'
import sys
data = open(sys.argv[1], "rb").read().ljust(32 * 1024, b"\0")
assert len(data) == 32 * 1024, "the self test does not fit in the boot ROM"
for i in range(0, len(data), 4):
    print(f"{int.from_bytes(data[i:i + 4], 'little'):08x}")
EOF
"${riscv}size" $name.elf
"${riscv}nm" $name.elf | awk '$3 == "slot" {print $1}' > $name.slot  # for a test that damages a key
done
echo "prepared in $work"
