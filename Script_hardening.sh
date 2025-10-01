#!/bin/bash

# ---------------------------------------------------------------------------
# Linux Hardening Script – based on ANSSI BP-028 Recommendations
#
# This script applies a set of security configurations for GNU/Linux systems
# following the French National Cybersecurity Agency (ANSSI) guidelines 
# described in "Configuration Recommendations for GNU/Linux Systems (BP-028)".
#
# Goal:
#   - Strengthen the security posture of a Debian-based system
#   - Apply kernel and network hardening parameters
#   - Restrict unnecessary services
#   - Enforce stricter file permissions
#   - Improve auditing and logging
#
# Notes:
#   - This script covers a subset of the BP-028 recommendations (v2.0).
#   - Some measures may need to be adapted to your environment (partitioning,
#     AppArmor/SELinux policies, TPM/UEFI configurations, etc.).
#   - Always test on a non-production system before deploying in production.
#
# Reference:
#   ANSSI – Best Practices for GNU/Linux configuration (BP-028 v2.0)
#   https://cyber.gouv.fr/publications/recommandations-de-configuration-dun-systeme-gnulinux
# ---------------------------------------------------------------------------

# Colors
GREEN="\e[32m"
YELLOW="\e[33m"
RESET="\e[0m"

ask_and_apply() {
    local question="$1"
    local action="$2"

    echo ""
    echo "$question"
    read -rp "[y/n]: " choice
    case "$choice" in
        y|Y)
            echo ">> Application..."
            eval "$action"
            ;;
        n|N)
            echo ">> Ignoré"
            ;;
        *)
            echo ">> Réponse invalide, ignoré"
            ;;
    esac
}

# ---------------------------------------------------------------------------
# [R1] Check: processor supports 64-bit
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R1] Check: processor supports 64-bit"

ARCH=$(uname -m)
if [[ "$ARCH" == "x86_64" || "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
  echo -e "  ${GREEN}[OK]${RESET} Architecture $ARCH : 64-bit support"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Architecture $ARCH : does NOT appear to support 64-bit (non-compliant with R1/R2)."
fi


# ---------------------------------------------------------------------------
# [R2] Check: OS installed in 64-bit mode, if hardware supports it
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R2] Check: OS installed in 64-bit mode, if hardware supports it"

BITS=$(getconf LONG_BIT)
if [ "$BITS" = "64" ]; then
  echo -e "  ${GREEN}[OK]${RESET} Kernel is 64-bit (OS in 64-bit mode)"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel is $BITS-bit (OS seems 32-bit) — non-compliant with R2 if hardware supports 64-bit."
fi

# ---------------------------------------------------------------------------
# [R3] Checking if system booted in UEFI mode...
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R3] Checking if system booted in UEFI mode..."
if [ -d /sys/firmware/efi ]; then
  echo -e "  ${GREEN}[OK]${RESET} System is running in UEFI mode."
else
  echo -e "  ${YELLOW}[WARN]${RESET} System is running in Legacy BIOS mode (NOT compliant with R3)."
  echo "      => Reinstallation in UEFI mode is required."
fi

# ---------------------------------------------------------------------------
# [R4] Check: Secure Boot must be enabled (if supported)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R4] Check: Secure Boot must be enabled (if supported)"

if command -v mokutil &>/dev/null; then
  if mokutil --sb-state 2>/dev/null | grep -qi "enabled"; then
    echo -e "  ${GREEN}[OK]${RESET} Secure Boot is enabled."
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Secure Boot is not enabled."
    echo "      => Enable Secure Boot in firmware settings (BIOS/UEFI)."
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} Tool 'mokutil' not installed – cannot check Secure Boot state."
  echo "      Install with: apt install mokutil"
fi


# ---------------------------------------------------------------------------
# [R5] Check: GRUB must be protected with a password
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R5] Check: GRUB must be protected with a password"

GRUB_FILES=("/boot/grub/grub.cfg" "/etc/grub.d/40_custom" "/etc/grub.d/01_password")

FOUND_SUPERUSER=0
FOUND_PASSWD=0

for file in "${GRUB_FILES[@]}"; do
  if [ -f "$file" ]; then
    grep -q "set superuser" "$file" && FOUND_SUPERUSER=1
    grep -q "password_pbkdf2" "$file" && FOUND_PASSWD=1
  fi
done

if [ $FOUND_SUPERUSER -eq 1 ] && [ $FOUND_PASSWD -eq 1 ]; then
  echo -e "  ${GREEN}[OK]${RESET} GRUB is protected with a password."
else
  echo -e "  ${YELLOW}[WARN]${RESET} GRUB does not appear to be protected by a password."
  echo "      => Generate a password with: grub-mkpasswd-pbkdf2"
  echo "      => Add 'set superuser' and 'password_pbkdf2' lines in /etc/grub.d/40_custom"
  echo "      => Then run: update-grub"
fi

ask_and_apply "R5 : Protéger GRUB par mot de passe ?" "grub-mkpasswd-pbkdf2"

# ---------------------------------------------------------------------------
# [R6] Check: Protect kernel command line and initramfs parameters
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R6] Check: Kernel command line and initramfs parameters protection"

# Vérification des permissions de grub.cfg
if [ -f /boot/grub/grub.cfg ]; then
  CFG_PERM=$(stat -c "%a" /boot/grub/grub.cfg)
  if [ "$CFG_PERM" -le 600 ]; then
    echo -e "  ${GREEN}[OK]${RESET} /boot/grub/grub.cfg permissions are restrictive ($CFG_PERM)"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} /boot/grub/grub.cfg permissions are too permissive ($CFG_PERM)"
    echo "      => Run: chmod 600 /boot/grub/grub.cfg"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} grub.cfg not found (system may not use GRUB)."
fi

# Vérification des paramètres actuels du noyau (proc/cmdline)
if grep -Eq "selinux=0|apparmor=0|init=/bin/bash" /proc/cmdline; then
  echo -e "  ${YELLOW}[WARN]${RESET} Insecure kernel parameters detected in /proc/cmdline:"
  grep -E "selinux=0|apparmor=0|init=/bin/bash" /proc/cmdline
  echo "      => Review bootloader configuration."
else
  echo -e "  ${GREEN}[OK]${RESET} Kernel command line does not contain insecure parameters."
fi

# Vérification des droits initramfs
if [ -d /boot ]; then
  for img in /boot/initrd.img*; do
    if [ -f "$img" ]; then
      IMG_PERM=$(stat -c "%a" "$img")
      if [ "$IMG_PERM" -le 644 ]; then
        echo -e "  ${GREEN}[OK]${RESET} $img permissions are restrictive ($IMG_PERM)"
      else
        echo -e "  ${YELLOW}[WARN]${RESET} $img permissions are too permissive ($IMG_PERM)"
        echo "      => Run: chmod 644 $img"
      fi
    fi
  done
fi

# ---------------------------------------------------------------------------
# [R7] Check: IOMMU must be enabled
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R7] Check: IOMMU must be enabled"

# Vérification dans la ligne de commande du noyau
if grep -Eq "intel_iommu=on|amd_iommu=on" /proc/cmdline; then
  echo -e "  ${GREEN}[OK]${RESET} IOMMU option found in kernel command line."
else
  echo -e "  ${YELLOW}[WARN]${RESET} No IOMMU option found in kernel command line."
  echo "      => Add 'intel_iommu=on' or 'amd_iommu=on' to GRUB_CMDLINE_LINUX in /etc/default/grub"
  echo "      => Then run: update-grub && reboot"
fi

# Vérification dans les logs du noyau
if dmesg | grep -qi "IOMMU enabled"; then
  echo -e "  ${GREEN}[OK]${RESET} Kernel reports that IOMMU is enabled."
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel does not report IOMMU enabled."
  echo "      => Ensure hardware supports VT-d (Intel) or AMD-Vi and option is enabled in BIOS/UEFI."
fi

ask_and_apply "R7 : Activer IOMMU ?" "sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX=\"intel_iommu=on amd_iommu=on\"/' /etc/default/grub && update-grub"

# ---------------------------------------------------------------------------
# [R8] Check: Kernel memory configuration options
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R8] Check: Kernel memory configuration options"

EXPECTED_OPTS=(
  "l1tf=full,force"
  "page_poison=on"
  "pti=on"
  "slab_nomerge=yes"
  "slub_debug=FZP"
  "spec_store_bypass_disable=seccomp"
  "spectre_v2=on"
  "mds=full,nosmt"
  "mce=0"
  "page_alloc.shuffle=1"
  "rng_core.default_quality=500"
)

CMDLINE=$(cat /proc/cmdline)

for opt in "${EXPECTED_OPTS[@]}"; do
  if echo "$CMDLINE" | grep -qw "$opt"; then
    echo -e "  ${GREEN}[OK]${RESET} Kernel parameter '$opt' is present"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Kernel parameter '$opt' is missing"
    echo "      => Add '$opt' to GRUB_CMDLINE_LINUX in /etc/default/grub"
  fi
done

ask_and_apply "R8 : Ajouter paramètres mémoire kernel ?" "sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX=\"l1tf=full,force pti=on slab_nomerge=yes spectre_v2=on page_poison=on slub_debug=FZP\"/' /etc/default/grub && update-grub"


# ---------------------------------------------------------------------------
# [R9] Check: Kernel configuration options (sysctl)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R9] Check: Kernel configuration options"

check_sysctl_param() {
  local param=$1
  local expected=$2
  local value
  value=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
  if [ "$value" = "$expected" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $param = $value"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $param = $value (expected $expected)"
    echo "      => Fix: echo '$param = $expected' >> /etc/sysctl.d/99-anssi-kernel.conf"
  fi
}

check_sysctl_param "kernel.dmesg_restrict" "1"
check_sysctl_param "kernel.kptr_restrict" "2"
check_sysctl_param "kernel.pid_max" "65536"
check_sysctl_param "kernel.perf_cpu_time_max_percent" "1"
check_sysctl_param "kernel.perf_event_max_sample_rate" "1"
check_sysctl_param "kernel.perf_event_paranoid" "2"
check_sysctl_param "kernel.randomize_va_space" "2"
check_sysctl_param "kernel.sysrq" "0"
check_sysctl_param "kernel.unprivileged_bpf_disabled" "1"
check_sysctl_param "kernel.panic_on_oops" "1"

ask_and_apply "R9 : Appliquer sysctl noyau ?" "echo 'kernel.kptr_restrict=2
kernel.pid_max=65536
kernel.perf_cpu_time_max_percent=1
kernel.perf_event_max_sample_rate=1
kernel.perf_event_paranoid=2
kernel.sysrq=0
kernel.unprivileged_bpf_disabled=1
kernel.panic_on_oops=1' > /etc/sysctl.d/99-anssi-kernel.conf && sysctl -p"

# ---------------------------------------------------------------------------
# [R10] Check: Disable kernel module loading
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R10] Check: Kernel module loading disabled"

# Vérifier sysctl
value=$(sysctl -n kernel.modules_disabled 2>/dev/null || echo "N/A")
if [ "$value" = "1" ]; then
  echo -e "  ${GREEN}[OK]${RESET} kernel.modules_disabled = 1 (loading new modules is disabled)"
else
  echo -e "  ${YELLOW}[WARN]${RESET} kernel.modules_disabled = $value (expected 1)"
  echo "      => Fix: echo 'kernel.modules_disabled = 1' >> /etc/sysctl.d/99-anssi-modules.conf"
  echo "      => Apply with: sysctl -p"
fi

# Vérifier liste des modules définis pour le boot
if [ -s /etc/modules ]; then
  echo -e "  ${YELLOW}[WARN]${RESET} /etc/modules contains modules set to load at boot:"
  cat /etc/modules
  echo "      => Review this list and keep only what is strictly required."
else
  echo -e "  ${GREEN}[OK]${RESET} /etc/modules is empty (no extra modules forced at boot)."
fi

# Vérifier modules chargés actuellement
echo "  [INFO] Currently loaded modules (lsmod | head -n 10):"
lsmod | head -n 10
echo "      => Review full list with: lsmod"

ask_and_apply "R10 : Désactiver modules kernel (RISQUE) ?" "echo 'kernel.modules_disabled=1' > /etc/sysctl.d/99-anssi-modules.conf && sysctl -p"


# ---------------------------------------------------------------------------
# [R11] Check: Enable and configure Yama LSM
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R11] Check: Yama Linux Security Module"

# Vérifier si l’option security=yama est passée au noyau
if grep -qw "security=yama" /proc/cmdline; then
  echo -e "  ${GREEN}[OK]${RESET} Kernel booted with 'security=yama'."
else
  echo -e "  ${YELLOW}[WARN]${RESET} 'security=yama' not found in kernel command line."
  echo "      => Add 'security=yama' to GRUB_CMDLINE_LINUX in /etc/default/grub"
  echo "      => Then run: update-grub && reboot"
fi

# Vérifier la valeur de kernel.yama.ptrace_scope
value=$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null || echo "N/A")
if [ "$value" != "N/A" ]; then
  if [ "$value" -ge 1 ]; then
    echo -e "  ${GREEN}[OK]${RESET} kernel.yama.ptrace_scope = $value (compliant)"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} kernel.yama.ptrace_scope = $value (expected >= 1)"
    echo "      => Fix: echo 'kernel.yama.ptrace_scope = 1' >> /etc/sysctl.d/99-anssi-yama.conf"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} kernel.yama.ptrace_scope not available."
  echo "      => Ensure kernel supports Yama (CONFIG_SECURITY_YAMA=y)"
fi

ask_and_apply "R11 : Activer Yama LSM ?" "echo 'security=yama' >> /etc/default/grub && update-grub && echo 'kernel.yama.ptrace_scope=1' > /etc/sysctl.d/99-anssi-yama.conf && sysctl -p"


# ---------------------------------------------------------------------------
# [R12] Check: IPv4 network configuration options
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R12] Check: IPv4 sysctl parameters"

check_sysctl_param() {
  local param=$1
  local expected=$2
  local value
  value=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
  if [ "$value" = "$expected" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $param = $value"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $param = $value (expected $expected)"
    echo "      => Fix: echo '$param = $expected' >> /etc/sysctl.d/99-anssi-ipv4.conf"
  fi
}

check_sysctl_param "net.core.bpf_jit_harden" "2"
check_sysctl_param "net.ipv4.ip_forward" "0"
check_sysctl_param "net.ipv4.conf.all.accept_local" "0"
check_sysctl_param "net.ipv4.conf.all.accept_redirects" "0"
check_sysctl_param "net.ipv4.conf.default.accept_redirects" "0"
check_sysctl_param "net.ipv4.conf.all.secure_redirects" "0"
check_sysctl_param "net.ipv4.conf.default.secure_redirects" "0"
check_sysctl_param "net.ipv4.conf.all.shared_media" "0"
check_sysctl_param "net.ipv4.conf.default.shared_media" "0"
check_sysctl_param "net.ipv4.conf.all.accept_source_route" "0"
check_sysctl_param "net.ipv4.conf.default.accept_source_route" "0"
check_sysctl_param "net.ipv4.conf.all.arp_filter" "1"
check_sysctl_param "net.ipv4.conf.all.arp_ignore" "2"
check_sysctl_param "net.ipv4.conf.all.route_localnet" "0"
check_sysctl_param "net.ipv4.conf.all.drop_gratuitous_arp" "1"
check_sysctl_param "net.ipv4.conf.default.rp_filter" "1"
check_sysctl_param "net.ipv4.conf.all.rp_filter" "1"
check_sysctl_param "net.ipv4.conf.default.send_redirects" "0"
check_sysctl_param "net.ipv4.conf.all.send_redirects" "0"
check_sysctl_param "net.ipv4.icmp_ignore_bogus_error_responses" "1"
check_sysctl_param "net.ipv4.ip_local_port_range" "32768    65535"
check_sysctl_param "net.ipv4.tcp_rfc1337" "1"
check_sysctl_param "net.ipv4.tcp_syncookies" "1"

ask_and_apply "R12 : Appliquer sysctl IPv4 ?" "echo 'net.core.bpf_jit_harden=2
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.secure_redirects=0
net.ipv4.conf.default.secure_redirects=0
net.ipv4.conf.all.shared_media=0
net.ipv4.conf.default.shared_media=0
net.ipv4.conf.all.arp_filter=1
net.ipv4.conf.all.arp_ignore=2
net.ipv4.conf.all.drop_gratuitous_arp=1
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.ip_local_port_range=\"32768 65535\"
net.ipv4.tcp_rfc1337=1' > /etc/sysctl.d/99-anssi-ipv4.conf && sysctl -p"

# ---------------------------------------------------------------------------
# [R13] Check: Disable IPv6 plan if unused
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R13] Check: IPv6 disable configuration"

check_sysctl_param() {
  local param=$1
  local expected=$2
  local value
  value=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
  if [ "$value" = "$expected" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $param = $value"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $param = $value (expected $expected)"
    echo "      => Fix: echo '$param = $expected' >> /etc/sysctl.d/99-anssi-ipv6.conf"
  fi
}

check_sysctl_param "net.ipv6.conf.default.disable_ipv6" "1"
check_sysctl_param "net.ipv6.conf.all.disable_ipv6" "1"

# Vérification paramètre GRUB
if grep -q "ipv6.disable=1" /proc/cmdline; then
  echo -e "  ${GREEN}[OK]${RESET} ipv6.disable=1 found in kernel command line"
else
  echo -e "  ${YELLOW}[WARN]${RESET} ipv6.disable=1 not present in kernel command line"
  echo "      => Add 'ipv6.disable=1' to GRUB_CMDLINE_LINUX in /etc/default/grub"
  echo "      => Then run: update-grub && reboot"
fi

ask_and_apply "R13 : Désactiver IPv6 ?" "echo 'net.ipv6.conf.all.disable_ipv6=1
net.ipv6.conf.default.disable_ipv6=1' > /etc/sysctl.d/99-anssi-ipv6.conf && sysctl -p && sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX=\"ipv6.disable=1\"/' /etc/default/grub && update-grub"

# ---------------------------------------------------------------------------
# [R14] Check: File system configuration options
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R14] Check: File system sysctl parameters"

check_sysctl_param() {
  local param=$1
  local expected=$2
  local value
  value=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
  if [ "$value" = "$expected" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $param = $value"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $param = $value (expected $expected)"
    echo "      => Fix: echo '$param = $expected' >> /etc/sysctl.d/99-anssi-fs.conf"
  fi
}

check_sysctl_param "fs.suid_dumpable" "0"
check_sysctl_param "fs.protected_fifos" "2"
check_sysctl_param "fs.protected_regular" "2"
check_sysctl_param "fs.protected_symlinks" "1"
check_sysctl_param "fs.protected_hardlinks" "1"

ask_and_apply "R14 : Protection fs sysctl ?" "echo 'fs.protected_fifos=2' > /etc/sysctl.d/99-anssi-fs.conf && sysctl -p"


# ---------------------------------------------------------------------------
# [R15] Check: Kernel build options for memory management
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R15] Check: Kernel compilation options for memory hardening"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  elif grep -q "^# $option is not set" "$KERNEL_CONFIG" 2>/dev/null && [ "$expected" = "n" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $option is disabled as expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_STRICT_KERNEL_RWX" "y"
  check_kernel_config "CONFIG_ARCH_OPTIONAL_KERNEL_RWX" "y"
  check_kernel_config "CONFIG_ARCH_HAS_STRICT_KERNEL_RWX" "y"
  check_kernel_config "CONFIG_DEBUG_WX" "y"
  check_kernel_config "CONFIG_DEBUG_FS" "n"
  check_kernel_config "CONFIG_STACKPROTECTOR" "y"
  check_kernel_config "CONFIG_STACKPROTECTOR_STRONG" "y"
  check_kernel_config "CONFIG_STRICT_DEVMEM" "y"
  check_kernel_config "CONFIG_IO_STRICT_DEVMEM" "y"
  check_kernel_config "CONFIG_SCHED_STACK_END_CHECK" "y"
  check_kernel_config "CONFIG_HARDENED_USERCOPY" "y"
  check_kernel_config "CONFIG_HARDENED_USERCOPY_FALLBACK" "n"
  check_kernel_config "CONFIG_VMAP_STACK" "y"
  check_kernel_config "CONFIG_REFCOUNT_FULL" "y"
  check_kernel_config "CONFIG_FORTIFY_SOURCE" "y"
  check_kernel_config "CONFIG_ACPI_CUSTOM_METHOD" "n"
  check_kernel_config "CONFIG_DEVKMEM" "n"
  check_kernel_config "CONFIG_PROC_KCORE" "n"
  check_kernel_config "CONFIG_COMPAT_VDSO" "n"
  check_kernel_config "CONFIG_SECURITY_DMESG_RESTRICT" "y"
  check_kernel_config "CONFIG_RETPOLINE" "y"
  check_kernel_config "CONFIG_LEGACY_VSYSCALL_NONE" "y"
  check_kernel_config "CONFIG_LEGACY_VSYSCALL_EMULATE" "n"
  check_kernel_config "CONFIG_LEGACY_VSYSCALL_XONLY" "n"
  check_kernel_config "CONFIG_X86_VSYSCALL_EMULATION" "n"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi

ask_and_apply "R15 → R25 : Vérifier options de compilation kernel (lecture seule)" "zcat /proc/config.gz | grep CONFIG_"


# ---------------------------------------------------------------------------
# [R16] Check: Kernel compilation options for data structure hardening
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R16] Check: Kernel compilation options for kernel data structures"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_DEBUG_CREDENTIALS" "y"
  check_kernel_config "CONFIG_DEBUG_NOTIFIERS" "y"
  check_kernel_config "CONFIG_DEBUG_LIST" "y"
  check_kernel_config "CONFIG_DEBUG_SG" "y"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi


# ---------------------------------------------------------------------------
# [R17] Check: Kernel compilation options for memory allocator
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R17] Check: Kernel compilation options for memory allocator"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  elif grep -q "^# $option is not set" "$KERNEL_CONFIG" 2>/dev/null && [ "$expected" = "n" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $option is disabled as expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_SLAB_FREELIST_RANDOM" "y"
  check_kernel_config "CONFIG_SLUB" "y"
  check_kernel_config "CONFIG_SLAB_FREELIST_HARDENED" "y"
  check_kernel_config "CONFIG_SLAB_MERGE_DEFAULT" "n"
  check_kernel_config "CONFIG_SLUB_DEBUG" "y"
  check_kernel_config "CONFIG_PAGE_POISONING" "y"
  check_kernel_config "CONFIG_PAGE_POISONING_NO_SANITY" "y"
  check_kernel_config "CONFIG_PAGE_POISONING_ZERO" "y"
  check_kernel_config "CONFIG_COMPAT_BRK" "n"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi

# ---------------------------------------------------------------------------
# [R18] Check: Kernel compilation options for module management
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R18] Check: Kernel compilation options for module management"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  elif grep -q "^# $option is not set" "$KERNEL_CONFIG" 2>/dev/null && [ "$expected" = "n" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $option is disabled as expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_MODULES" "y"
  check_kernel_config "CONFIG_STRICT_MODULE_RWX" "y"
  check_kernel_config "CONFIG_MODULE_SIG" "y"
  check_kernel_config "CONFIG_MODULE_SIG_FORCE" "y"
  check_kernel_config "CONFIG_MODULE_SIG_ALL" "y"
  check_kernel_config "CONFIG_MODULE_SIG_SHA512" "y"
  grep -q '^CONFIG_MODULE_SIG_HASH="sha512"' "$KERNEL_CONFIG" \
    && echo -e "  ${GREEN}[OK]${RESET} CONFIG_MODULE_SIG_HASH set to sha512" \
    || echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_MODULE_SIG_HASH not set to sha512"
  grep -q '^CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"' "$KERNEL_CONFIG" \
    && echo -e "  ${GREEN}[OK]${RESET} CONFIG_MODULE_SIG_KEY is set" \
    || echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_MODULE_SIG_KEY not set as expected"
  check_kernel_config "CONFIG_PANIC_ON_OOPS" "y"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi


# ---------------------------------------------------------------------------
# [R19] Check: Kernel compilation options for abnormal events
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R19] Check: Kernel compilation options for abnormal events"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_BUG" "y"
  check_kernel_config "CONFIG_PANIC_ON_OOPS" "y"

  if grep -q '^CONFIG_PANIC_TIMEOUT=-1' "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} CONFIG_PANIC_TIMEOUT = -1"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_PANIC_TIMEOUT not set to -1"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi


# ---------------------------------------------------------------------------
# [R20] Check: Kernel compilation options for security primitives
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R20] Check: Kernel compilation options for security primitives"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  elif grep -q "^# $option is not set" "$KERNEL_CONFIG" 2>/dev/null && [ "$expected" = "n" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $option is disabled as expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_SECCOMP" "y"
  check_kernel_config "CONFIG_SECCOMP_FILTER" "y"
  check_kernel_config "CONFIG_SECURITY" "y"
  check_kernel_config "CONFIG_SECURITY_YAMA" "y"
  check_kernel_config "CONFIG_SECURITY_WRITABLE_HOOKS" "n"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi


# ---------------------------------------------------------------------------
# [R21] Check: Kernel compilation options for GCC plugins
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R21] Check: Kernel compilation options for GCC plugins"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_GCC_PLUGINS" "y"
  check_kernel_config "CONFIG_GCC_PLUGIN_LATENT_ENTROPY" "y"
  check_kernel_config "CONFIG_GCC_PLUGIN_STACKLEAK" "y"
  check_kernel_config "CONFIG_GCC_PLUGIN_STRUCTLEAK" "y"
  check_kernel_config "CONFIG_GCC_PLUGIN_STRUCTLEAK_BYREF_ALL" "y"
  # Vérifie au moins une des deux protections de randomisation
  if grep -q "^CONFIG_GCC_PLUGIN_RANDSTRUCT=y" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} CONFIG_GCC_PLUGIN_RANDSTRUCT = y"
  elif grep -q "^CONFIG_GCC_PLUGIN_RANDSTRUCT_PERFORMANCE=y" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} CONFIG_GCC_PLUGIN_RANDSTRUCT_PERFORMANCE = y (performance mode)"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Neither CONFIG_GCC_PLUGIN_RANDSTRUCT nor CONFIG_GCC_PLUGIN_RANDSTRUCT_PERFORMANCE set"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi

# ---------------------------------------------------------------------------
# [R22] Check: Kernel compilation options for networking stack
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R22] Check: Kernel compilation options for networking stack"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  elif grep -q "^# $option is not set" "$KERNEL_CONFIG" 2>/dev/null && [ "$expected" = "n" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $option is disabled as expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config "CONFIG_IPV6" "n"
  check_kernel_config "CONFIG_SYN_COOKIES" "y"
  check_kernel_config "CONFIG_NETFILTER" "y"
  check_kernel_config "CONFIG_NETFILTER_ADVANCED" "n"
  check_kernel_config "CONFIG_INET_DIAG" "n"
  check_kernel_config "CONFIG_TCP_MD5SIG" "y"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi


# ---------------------------------------------------------------------------
# [R23] Check: Kernel compilation options for miscellaneous behaviors
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R23] Check: Kernel compilation options for miscellaneous behaviors"

KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config_disabled() {
  local option=$1
  if grep -q "^# $option is not set" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option is disabled as expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option should be disabled (not set)"
  fi
}

if [ -f "$KERNEL_CONFIG" ]; then
  check_kernel_config_disabled "CONFIG_KEXEC"
  check_kernel_config_disabled "CONFIG_HIBERNATION"
  check_kernel_config_disabled "CONFIG_BINFMT_MISC"
  check_kernel_config_disabled "CONFIG_LEGACY_PTYS"
  check_kernel_config_disabled "CONFIG_MODULES"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
fi


# ---------------------------------------------------------------------------
# [R24] Check: Kernel compilation options for 32-bit architectures
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R24] Check: Kernel compilation options for 32-bit x86 architectures"

ARCH=$(uname -m)
KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [[ "$ARCH" == "i386" || "$ARCH" == "i686" ]]; then
  if [ -f "$KERNEL_CONFIG" ]; then
    check_kernel_config "CONFIG_HIGHMEM64G" "y"
    check_kernel_config "CONFIG_X86_PAE" "y"
    grep -q "^CONFIG_DEFAULT_MMAP_MIN_ADDR=65536" "$KERNEL_CONFIG" 2>/dev/null \
      && echo -e "  ${GREEN}[OK]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR = 65536" \
      || echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR not set to 65536"
    check_kernel_config "CONFIG_RANDOMIZE_BASE" "y"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
  fi
else
  echo -e "  ${GREEN}[OK]${RESET} Not a 32-bit x86 system (R24 not applicable)"
fi


# ---------------------------------------------------------------------------
# [R25] Check: Kernel compilation options for x86_64 architectures
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R25] Check: Kernel compilation options for x86_64 architectures"

ARCH=$(uname -m)
KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null || true
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  elif grep -q "^# $option is not set" "$KERNEL_CONFIG" 2>/dev/null && [ "$expected" = "n" ]; then
    echo -e "  ${GREEN}[OK]${RESET} $option is disabled as expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [[ "$ARCH" == "x86_64" || "$ARCH" == "amd64" ]]; then
  if [ -f "$KERNEL_CONFIG" ]; then
    check_kernel_config "CONFIG_X86_64" "y"
    grep -q '^CONFIG_DEFAULT_MMAP_MIN_ADDR=65536' "$KERNEL_CONFIG" 2>/dev/null \
      && echo -e "  ${GREEN}[OK]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR = 65536" \
      || echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR not set to 65536"
    check_kernel_config "CONFIG_RANDOMIZE_BASE" "y"
    check_kernel_config "CONFIG_RANDOMIZE_MEMORY" "y"
    check_kernel_config "CONFIG_PAGE_TABLE_ISOLATION" "y"

    # Options attendues désactivées
    if grep -q '^# CONFIG_IA32_EMULATION is not set' "$KERNEL_CONFIG" 2>/dev/null; then
      echo -e "  ${GREEN}[OK]${RESET} CONFIG_IA32_EMULATION is disabled (not set)"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_IA32_EMULATION should be disabled (not set)"
    fi

    if grep -q '^# CONFIG_MODIFY_LDT_SYSCALL is not set' "$KERNEL_CONFIG" 2>/dev/null; then
      echo -e "  ${GREEN}[OK]${RESET} CONFIG_MODIFY_LDT_SYSCALL is disabled (not set)"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_MODIFY_LDT_SYSCALL should be disabled (not set)"
    fi

  else
    echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
  fi
else
  echo -e "  ${GREEN}[OK]${RESET} Not an x86_64 system — R25 not applicable"
fi


# ---------------------------------------------------------------------------
# [R26] Check: Kernel compilation options for ARM architectures
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R26] Check: Kernel compilation options for ARM architectures"

ARCH=$(uname -m)
KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null || true
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [[ "$ARCH" == "arm"* || "$ARCH" == "aarch64" ]]; then
  if [ -f "$KERNEL_CONFIG" ]; then
    grep -q '^CONFIG_DEFAULT_MMAP_MIN_ADDR=32768' "$KERNEL_CONFIG" 2>/dev/null \
      && echo -e "  ${GREEN}[OK]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR = 32768" \
      || echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR not set to 32768"

    check_kernel_config "CONFIG_VMSPLIT_3G" "y"
    check_kernel_config "CONFIG_STRICT_MEMORY_RWX" "y"
    check_kernel_config "CONFIG_CPU_SW_DOMAIN_PAN" "y"

    if grep -q '^# CONFIG_OABI_COMPAT is not set' "$KERNEL_CONFIG" 2>/dev/null; then
      echo -e "  ${GREEN}[OK]${RESET} CONFIG_OABI_COMPAT is disabled (not set)"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_OABI_COMPAT should be disabled (not set)"
    fi
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
  fi
else
  echo -e "  ${GREEN}[OK]${RESET} Not an ARM system — R26 not applicable"
fi


# ---------------------------------------------------------------------------
# [R27] Check: Kernel compilation options for ARM64 architectures
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R27] Check: Kernel compilation options for ARM64 architectures"

ARCH=$(uname -m)
KERNEL_CONFIG="/boot/config-$(uname -r)"
if [ ! -f "$KERNEL_CONFIG" ] && [ -f /proc/config.gz ]; then
  modprobe configs 2>/dev/null || true
  zcat /proc/config.gz > /tmp/kernel_config_$$
  KERNEL_CONFIG="/tmp/kernel_config_$$"
fi

check_kernel_config() {
  local option=$1
  local expected=$2
  if grep -q "^$option=$expected" "$KERNEL_CONFIG" 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} $option = $expected"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $option not set to $expected"
  fi
}

if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
  if [ -f "$KERNEL_CONFIG" ]; then
    grep -q '^CONFIG_DEFAULT_MMAP_MIN_ADDR=32768' "$KERNEL_CONFIG" 2>/dev/null \
      && echo -e "  ${GREEN}[OK]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR = 32768" \
      || echo -e "  ${YELLOW}[WARN]${RESET} CONFIG_DEFAULT_MMAP_MIN_ADDR not set to 32768"

    check_kernel_config "CONFIG_RANDOMIZE_BASE" "y"
    check_kernel_config "CONFIG_ARM64_SW_TTBR0_PAN" "y"
    check_kernel_config "CONFIG_UNMAP_KERNEL_AT_EL0" "y"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Kernel configuration file not found (/boot/config-$(uname -r))"
  fi
else
  echo -e "  ${GREEN}[OK]${RESET} Not an ARM64 system — R27 not applicable"
fi


# ---------------------------------------------------------------------------
# [R28] Check: Recommended partitioning and mount options
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R28] Check: Partitioning and mount options"

check_mount_option() {
  local mountpoint=$1
  local option=$2
  if mount | grep -E "on $mountpoint " | grep -q "$option"; then
    echo -e "  ${GREEN}[OK]${RESET} $mountpoint has $option"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} $mountpoint missing $option"
  fi
}

# /boot
if mount | grep -q "on /boot "; then
  check_mount_option "/boot" "nosuid"
  check_mount_option "/boot" "nodev"
  check_mount_option "/boot" "noexec"
else
  echo -e "  ${YELLOW}[WARN]${RESET} /boot not on a separate partition or not mounted"
fi

# /opt
if mount | grep -q "on /opt "; then
  check_mount_option "/opt" "nosuid"
  check_mount_option "/opt" "nodev"
fi

# /tmp
if mount | grep -q "on /tmp "; then
  check_mount_option "/tmp" "nosuid"
  check_mount_option "/tmp" "nodev"
  check_mount_option "/tmp" "noexec"
else
  echo -e "  ${YELLOW}[WARN]${RESET} /tmp not on a separate partition"
fi

# /srv
if mount | grep -q "on /srv "; then
  check_mount_option "/srv" "nosuid"
  check_mount_option "/srv" "nodev"
fi

# /home
if mount | grep -q "on /home "; then
  check_mount_option "/home" "nosuid"
  check_mount_option "/home" "nodev"
  check_mount_option "/home" "noexec"
fi

# /proc
if mount | grep -q "on /proc "; then
  check_mount_option "/proc" "hidepid=2"
fi

# /usr
if mount | grep -q "on /usr "; then
  check_mount_option "/usr" "nodev"
fi

# /var
if mount | grep -q "on /var "; then
  check_mount_option "/var" "nosuid"
  check_mount_option "/var" "nodev"
  check_mount_option "/var" "noexec"
fi

# /var/log
if mount | grep -q "on /var/log "; then
  check_mount_option "/var/log" "nosuid"
  check_mount_option "/var/log" "nodev"
  check_mount_option "/var/log" "noexec"
fi

# /var/tmp
if mount | grep -q "on /var/tmp "; then
  check_mount_option "/var/tmp" "nosuid"
  check_mount_option "/var/tmp" "nodev"
  check_mount_option "/var/tmp" "noexec"
fi

ask_and_apply "R28 : Monter /tmp, /home, /var avec noexec,nodev,nosuid ?" "echo 'Modifier /etc/fstab manuellement recommandé'"


# ---------------------------------------------------------------------------
# [R29] Check: Restrict access to /boot
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R29] Check: Restrict access to /boot"

# Vérifier si /boot est monté automatiquement
if grep -q " /boot " /etc/fstab; then
  if grep -q " /boot " /etc/fstab | grep -q "noauto"; then
    echo -e "  ${GREEN}[OK]${RESET} /boot is configured with 'noauto' in /etc/fstab"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} /boot is mounted automatically (missing 'noauto')"
    echo "      => Recommended: add 'noauto' option in /etc/fstab"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} /boot not listed in /etc/fstab (check manually)"
fi

ask_and_apply "R29 : Restreindre /boot ?" "chmod 700 /boot"


# Vérifier les permissions du dossier /boot
if [ -d /boot ]; then
  PERM=$(stat -c "%a" /boot)
  OWNER=$(stat -c "%U:%G" /boot)
  if [ "$PERM" -le 750 ] && [ "$OWNER" = "root:root" ]; then
    echo -e "  ${GREEN}[OK]${RESET} /boot permissions are $PERM and owner is $OWNER"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} /boot permissions are $PERM and owner is $OWNER"
    echo "      => Recommended: chown root:root /boot && chmod 700 /boot"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} /boot directory not found"
fi


# ---------------------------------------------------------------------------
# [R30] Check: Disable unused user accounts
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R30] Check: User accounts status"

# Fonction pour afficher un tableau ASCII des utilisateurs avec colonnes larges
print_user_table() {
  printf "%-25s | %-8s | %-30s | %-25s | %-12s\n" "User" "UID" "Home" "Shell" "Status"
  printf "%-25s-+-%-8s-+-%-30s-+-%-25s-+-%-12s\n" \
         "-------------------------" "--------" "------------------------------" "-------------------------" "------------"

  while IFS=: read -r user pass uid gid home shell; do
    # Vérifier si compte est verrouillé
    if passwd -S "$user" 2>/dev/null | grep -q " L "; then
      status="Locked"
    else
      status="Active"
    fi

    printf "%-25s | %-8s | %-30s | %-25s | %-12s\n" "$user" "$uid" "$home" "$shell" "$status"
  done < /etc/passwd
}

print_user_table

echo
echo "Recommendation:"
echo "  - Lock unused accounts with: usermod -L <username> or passwd -l <username>"
echo "  - Remove accounts not required with: userdel -r <username>"

ask_and_apply "R30 : Vérifier comptes utilisateurs ?" "awk -F: '{print \$1,\$3,\$6,\$7}' /etc/passwd"


# ---------------------------------------------------------------------------
# [R31] Check: Enforce strong and unique passwords
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R31] Check: Strong password policy"

# Vérifier si des comptes ont un mot de passe vide
EMPTY_PASS=$(awk -F: '($2 == "" ) {print $1}' /etc/shadow)
if [ -n "$EMPTY_PASS" ]; then
  echo -e "  ${YELLOW}[WARN]${RESET} The following accounts have EMPTY passwords:"
  echo "$EMPTY_PASS" | sed 's/^/    - /'
else
  echo -e "  ${GREEN}[OK]${RESET} No accounts with empty passwords"
fi

# Vérifier si pam_pwquality est utilisé
if grep -q "pam_pwquality.so" /etc/pam.d/common-password 2>/dev/null; then
  echo -e "  ${GREEN}[OK]${RESET} pam_pwquality is enabled (password complexity enforced)"
else
  echo -e "  ${YELLOW}[WARN]${RESET} pam_pwquality not configured in /etc/pam.d/common-password"
  echo "      => Install and configure libpam-pwquality"
fi

# Vérifier si un fichier pwquality.conf existe
if [ -f /etc/security/pwquality.conf ]; then
  echo -e "  ${GREEN}[OK]${RESET} /etc/security/pwquality.conf found (custom rules may apply)"
else
  echo -e "  ${YELLOW}[WARN]${RESET} /etc/security/pwquality.conf not found"
fi

# Vérifier si une politique de renouvellement est définie
if grep -q "PASS_MAX_DAYS" /etc/login.defs; then
  MAX_DAYS=$(grep "^PASS_MAX_DAYS" /etc/login.defs | awk '{print $2}')
  echo -e "  ${GREEN}[OK]${RESET} PASS_MAX_DAYS is set to $MAX_DAYS days in /etc/login.defs"
else
  echo -e "  ${YELLOW}[WARN]${RESET} No PASS_MAX_DAYS policy found in /etc/login.defs"
fi

ask_and_apply "R31 : Installer pam_pwquality ?" "apt install -y libpam-pwquality"


# ---------------------------------------------------------------------------
# [R32] Check: Expire local user sessions on inactivity
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R32] Check: Expire local user sessions (TTY/graphical)"

# Vérification de TMOUT dans /etc/profile ou /etc/bash.bashrc
if grep -Eq "TMOUT=[0-9]+" /etc/profile /etc/bash.bashrc 2>/dev/null; then
  VAL=$(grep -E "TMOUT=[0-9]+" /etc/profile /etc/bash.bashrc | head -n1 | cut -d= -f2)
  echo -e "  ${GREEN}[OK]${RESET} TMOUT is set to $VAL seconds in shell config"
else
  echo -e "  ${YELLOW}[WARN]${RESET} TMOUT not configured in /etc/profile or /etc/bash.bashrc"
  echo "      => Add: TMOUT=600 ; readonly TMOUT"
fi

# Vérification de systemd-logind
if [ -f /etc/systemd/logind.conf ]; then
  IDLE_ACTION=$(grep -E "^IdleAction=" /etc/systemd/logind.conf | cut -d= -f2)
  IDLE_SEC=$(grep -E "^IdleActionSec=" /etc/systemd/logind.conf | cut -d= -f2)
  if [ -n "$IDLE_ACTION" ] && [ -n "$IDLE_SEC" ]; then
    echo -e "  ${GREEN}[OK]${RESET} systemd-logind IdleAction=$IDLE_ACTION after $IDLE_SEC"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} systemd-logind IdleAction not properly configured"
    echo "      => Recommended: set IdleAction=lock and IdleActionSec=10min in /etc/systemd/logind.conf"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} /etc/systemd/logind.conf not found (systemd-logind missing?)"
fi

# Rappel pour environnements graphiques
echo
echo "For graphical sessions: configure screensaver/lock in GNOME, KDE, XFCE, etc."

ask_and_apply "R32 : Timeout session root (TMOUT=120) ?" "echo 'TMOUT=120' >> /etc/profile"


# ---------------------------------------------------------------------------
# [R33] Check: Accountability of administrative actions
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R33] Check: Accountability of administrative actions"

# Vérifier si le compte root est verrouillé
if passwd -S root 2>/dev/null | grep -q " L "; then
  echo -e "  ${GREEN}[OK]${RESET} root account is locked"
else
  echo -e "  ${YELLOW}[WARN]${RESET} root account is still active"
  echo "      => Lock root with: usermod -L -e 1 root && usermod -s /bin/false root"
fi

# Vérifier la présence de sudo
if command -v sudo >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} sudo is installed"
else
  echo -e "  ${YELLOW}[WARN]${RESET} sudo is not installed"
  echo "      => Install with: apt install sudo"
fi

# Vérifier que sudo journalise bien les actions
if grep -q "log_input" /etc/sudoers 2>/dev/null || grep -q "log_output" /etc/sudoers 2>/dev/null; then
  echo -e "  ${GREEN}[OK]${RESET} sudo is configured to log commands"
else
  echo -e "  ${YELLOW}[WARN]${RESET} sudo not configured to log input/output"
  echo "      => Add in /etc/sudoers: Defaults log_output"
fi

# Vérifier la présence d’auditd
if systemctl is-enabled auditd >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} auditd service is enabled"
else
  echo -e "  ${YELLOW}[WARN]${RESET} auditd service not enabled"
  echo "      => Install and enable with: apt install auditd && systemctl enable auditd --now"
fi

# Vérifier si règles execve/execveat sont en place
if auditctl -l 2>/dev/null | grep -q "execve"; then
  echo -e "  ${GREEN}[OK]${RESET} auditd rules for execve/execveat are active"
else
  echo -e "  ${YELLOW}[WARN]${RESET} auditd not logging process executions"
  echo "      => Add to /etc/audit/rules.d/anssi.rules:"
  echo "         -a exit,always -F arch=b64 -S execve,execveat"
  echo "         -a exit,always -F arch=b32 -S execve,execveat"
  echo "      => Then run: augenrules --load"
fi

ask_and_apply "R33 : Installer sudo et auditer ?" "apt install -y sudo && echo 'Defaults log_output' >> /etc/sudoers"


# ---------------------------------------------------------------------------
# [R34] Check: Disable service accounts
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R34] Check: Disable service accounts"

# Liste des comptes de service communs (à adapter selon distribution)
SERVICE_ACCOUNTS="daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats nobody"

printf "%-20s | %-8s | %-30s | %-25s | %-12s\n" "User" "UID" "Home" "Shell" "Status"
printf "%-20s-+-%-8s-+-%-30s-+-%-25s-+-%-12s\n" \
       "--------------------" "--------" "------------------------------" "-------------------------" "------------"

for user in $SERVICE_ACCOUNTS; do
  if id "$user" >/dev/null 2>&1; then
    uid=$(id -u "$user")
    home=$(getent passwd "$user" | cut -d: -f6)
    shell=$(getent passwd "$user" | cut -d: -f7)
    if passwd -S "$user" 2>/dev/null | grep -q " L "; then
      status="Locked"
    else
      status="Active"
    fi
    printf "%-20s | %-8s | %-30s | %-25s | %-12s\n" "$user" "$uid" "$home" "$shell" "$status"
  fi
done

echo
echo "Recommendation:"
echo "  - Lock service accounts with: usermod -L -e 1 <user>"
echo "  - Disable login shell with:   usermod -s /usr/sbin/nologin <user>"

ask_and_apply "R34 : Verrouiller comptes inutiles ?" "usermod -L daemon"


# ---------------------------------------------------------------------------
# [R35] Check: Unique and exclusive service accounts
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R35] Check: Unique and exclusive service accounts"

# Récupérer la liste des services actifs
SERVICES=$(systemctl list-units --type=service --state=running --no-legend | awk '{print $1}')

printf "%-35s | %-20s\n" "Service" "Running as user"
printf "%-35s-+-%-20s\n" "-----------------------------------" "--------------------"

for svc in $SERVICES; do
  # Chercher le process principal du service
  PID=$(systemctl show -p MainPID "$svc" | cut -d= -f2)
  if [ "$PID" -gt 0 ]; then
    USER=$(ps -o user= -p "$PID" 2>/dev/null)
    if [ -n "$USER" ]; then
      if [ "$USER" = "nobody" ] || [ "$USER" = "daemon" ]; then
        echo -e "$(printf "%-35s | %-20s" "$svc" "$USER")  ${YELLOW}[WARN]${RESET} Not unique, should use dedicated account"
      else
        echo -e "$(printf "%-35s | %-20s" "$svc" "$USER")  ${GREEN}[OK]${RESET}"
      fi
    fi
  fi
done

echo
echo "Recommendation:"
echo "  - Ensure each service (nginx, mysql, php, etc.) has a dedicated account."
echo "  - Avoid running services as 'nobody' or shared accounts."

ask_and_apply "R35 : Vérifier comptes services dédiés (lecture seule)" "systemctl status"


# ---------------------------------------------------------------------------
# [R36] Check: Default UMASK values
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R36] Check: Default UMASK values"

# Vérification de la UMASK dans /etc/profile
if grep -Eq "umask[[:space:]]+0077" /etc/profile /etc/bash.bashrc /etc/login.defs 2>/dev/null; then
  echo -e "  ${GREEN}[OK]${RESET} UMASK 0077 is set for user shells"
else
  echo -e "  ${YELLOW}[WARN]${RESET} UMASK 0077 not found in global shell configs"
  echo "      => Add 'umask 0077' to /etc/profile"
fi

# Vérification des services systemd avec directive UMask
SYSTEMD_UNIT_DIR="/etc/systemd/system"
if grep -R "UMask=" $SYSTEMD_UNIT_DIR 2>/dev/null | grep -q "0027"; then
  echo -e "  ${GREEN}[OK]${RESET} Some systemd services use UMask=0027"
else
  echo -e "  ${YELLOW}[WARN]${RESET} No UMask=0027 found in systemd service overrides"
  echo "      => Add 'UMask=0027' in [Service] section of critical service units"
fi

echo
echo "Recommendation:"
echo "  - Set UMASK 0077 in /etc/profile for user shells"
echo "  - For systemd services, use 'UMask=0027' in service unit files or overrides"

ask_and_apply "R36 : Forcer umask ?" "echo 'umask 0077' >> /etc/profile"


# ---------------------------------------------------------------------------
# [R37] Check: Use Mandatory Access Control (MAC)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R37] Check: Use Mandatory Access Control (MAC)"

# Vérifier si AppArmor ou SELinux est actif
if command -v getenforce >/dev/null 2>&1; then
  MODE=$(getenforce 2>/dev/null)
  if [ "$MODE" = "Enforcing" ]; then
    echo -e "  ${GREEN}[OK]${RESET} SELinux is enabled and enforcing"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} SELinux installed but not enforcing (mode: $MODE)"
  fi
elif systemctl is-active apparmor >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} AppArmor is active"
else
  echo -e "  ${YELLOW}[WARN]${RESET} No MAC (SELinux/AppArmor) enabled"
  echo "      => Recommended: enable AppArmor (Debian/Ubuntu) or SELinux (Fedora/RHEL)"
fi



# Vérifier que sudo est installé
if command -v sudo >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} sudo is installed"
  
  # Vérifier les droits du binaire sudo
  SUDO_PERM=$(stat -c "%a %U:%G" "$(command -v sudo)")
  echo "  sudo binary permissions: $SUDO_PERM"
  
  # Vérifier si seuls les membres du groupe sudo ont accès
  if grep -q "^%sudo" /etc/sudoers; then
    echo -e "  ${GREEN}[OK]${RESET} sudo restricted to group 'sudo'"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} sudo not restricted to a dedicated group"
    echo "      => Edit /etc/sudoers to restrict usage to group 'sudo'"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} sudo not installed"
fi

echo
echo "Recommendation:"
echo "  - Enable AppArmor or SELinux and set to enforcing mode"
echo "  - Restrict sudo execution to group 'sudo'"
echo "  - Audit sudoers configuration to grant least privilege only"

ask_and_apply "R37 : Activer AppArmor/SELinux ?" "aa-status || sestatus"


# ---------------------------------------------------------------------------
# [R38] Check: Dedicated group for sudo usage
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R38] Check: Dedicated group for sudo usage"

# Vérifier si le groupe sudogrp existe
if getent group sudogrp >/dev/null; then
  echo -e "  ${GREEN}[OK]${RESET} Group 'sudogrp' exists"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Group 'sudogrp' does not exist"
  echo "      => Create it with: groupadd sudogrp"
fi

# Vérifier les permissions du binaire sudo
if [ -x /usr/bin/sudo ]; then
  PERM=$(stat -c "%a %U:%G" /usr/bin/sudo)
  if stat -c "%a" /usr/bin/sudo | grep -q "750\|7500\|4750"; then
    if stat -c "%G" /usr/bin/sudo | grep -q "sudogrp"; then
      echo -e "  ${GREEN}[OK]${RESET} /usr/bin/sudo restricted to group 'sudogrp' (permissions: $PERM)"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} /usr/bin/sudo not owned by group 'sudogrp' (current: $PERM)"
      echo "      => Run: chown root:sudogrp /usr/bin/sudo && chmod 4750 /usr/bin/sudo"
    fi
  else
    echo -e "  ${YELLOW}[WARN]${RESET} /usr/bin/sudo permissions too open (current: $PERM)"
    echo "      => Run: chmod 4750 /usr/bin/sudo"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} /usr/bin/sudo not found"
fi

# Vérifier la configuration sudoers
if grep -q "^%sudogrp" /etc/sudoers 2>/dev/null; then
  echo -e "  ${GREEN}[OK]${RESET} /etc/sudoers configured for group 'sudogrp'"
else
  echo -e "  ${YELLOW}[WARN]${RESET} /etc/sudoers not configured for group 'sudogrp'"
  echo "      => Add with visudo: %sudogrp ALL=(ALL:ALL) ALL"
fi

echo
echo "Recommendation:"
echo "  - Use 'sudogrp' as the only group allowed to run sudo"
echo "  - Set /usr/bin/sudo to root:sudogrp with mode 4750"
echo "  - Maintain sudoers rules using visudo"

ask_and_apply "R38 : Créer groupe sudo dédié ?" "groupadd sudogrp && echo '%sudogrp ALL=(ALL:ALL) ALL' >> /etc/sudoers"


# ---------------------------------------------------------------------------
# [R39] Check: Secure sudoers configuration directives
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R39] Check: Secure sudoers configuration directives"

SUDOERS="/etc/sudoers"

if [ -f "$SUDOERS" ]; then
  # Vérifications des directives
  check_sudo_directive() {
    local directive=$1
    if grep -Eq "Defaults.*\b$directive\b" "$SUDOERS"; then
      echo -e "  ${GREEN}[OK]${RESET} Directive '$directive' is set in sudoers"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} Directive '$directive' missing in sudoers"
    fi
  }

  check_sudo_directive "noexec"
  check_sudo_directive "requiretty"
  check_sudo_directive "use_pty"
  if grep -Eq "Defaults.*umask=00(27|77)" "$SUDOERS"; then
    echo -e "  ${GREEN}[OK]${RESET} Directive 'umask' set to restrictive value"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Directive 'umask' not found or too permissive"
  fi
  check_sudo_directive "ignore_dot"
  check_sudo_directive "env_reset"

else
  echo -e "  ${YELLOW}[WARN]${RESET} /etc/sudoers file not found"
fi

echo
echo "Recommendation:"
echo "  - Edit /etc/sudoers with visudo"
echo "  - Add the following lines by default:"
echo "      Defaults noexec,requiretty,use_pty,umask=0077"
echo "      Defaults ignore_dot,env_reset"

ask_and_apply "R39 : Appliquer directives sudoers par défaut ?" "echo 'Defaults noexec,requiretty,use_pty,umask=0077' >> /etc/sudoers"


# ---------------------------------------------------------------------------
# [R40] Check: Use non-privileged runas users for sudo rules
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R40] Check: sudo rules should target non-privileged users"

SUDO_FILES=(/etc/sudoers /etc/sudoers.d/*)
TMP_RULES=$(mktemp)

# collect relevant lines (ignore comments, Defaults, Alias, and blank lines)
for f in "${SUDO_FILES[@]}"; do
  [ -r "$f" ] || continue
  # skip binary files and directories safely
  if [ -f "$f" ]; then
    sed -n 's/\t/ /g; s/^[[:space:]]*//; /^#/d; /^$/d; /^Defaults/Id; /^Cmnd_Alias/Id; /^User_Alias/Id; /^Runas_Alias/Id; /^Host_Alias/Id; /^Host_Alias/Id; p' "$f" \
      >> "$TMP_RULES"
  fi
done

# header for table
printf "%-30s | %-25s | %-50s | %-8s\n" "User_spec" "RunAs" "Command_spec" "Verdict"
printf "%-30s-+-%-25s-+-%-50s-+-%-8s\n" "------------------------------" "-------------------------" "--------------------------------------------------" "--------"

# process each rule line
while IFS= read -r line; do
  # ignore lines that don't look like rules (heuristic: must contain '=' and not start with include)
  if ! echo "$line" | grep -q "="; then
    continue
  fi

  # split left and right of '='
  left=$(echo "$line" | awk -F= '{print $1}' | sed 's/[[:space:]]*$//')
  right=$(echo "$line" | awk -F= '{print $2}' | sed 's/^[[:space:]]*//')

  # left may include host after user; keep full left as User_spec
  user_spec=$(echo "$left" | sed 's/[[:space:]]\+/ /g')

  # extract runas parentheses if present
  if echo "$right" | grep -q "("; then
    runas=$(echo "$right" | sed -n 's/.*(\([^)]*\)).*/\1/p')
    # command_spec is the remaining after the ) token
    command_spec=$(echo "$right" | sed -E 's/^[^(]*\)[[:space:]]*//')
  else
    # no explicit runas -> default is root
    runas="root (implicit)"
    command_spec="$right"
  fi

  # normalize runas whitespace
  runas=$(echo "$runas" | tr -s ' ')

  # decide verdict:
  # - BAD if runas contains "root" or "ALL" or "(ALL" or is implicit root
  # - WARN if runas contains common privileged groups/users like 'root' or '0' tokens
  # - OK if runas lists a specific non-root account/user
  verdict="OK"
  if echo "$runas" | grep -Eiq "(^|[ ,])root([ ,]|$)"; then
    verdict="WARN"
  elif echo "$runas" | grep -Eiq "(^|[ ,])ALL([ ,]|$)"; then
    verdict="WARN"
  elif [ "$runas" = "root (implicit)" ]; then
    verdict="WARN"
  fi

  # if the command_spec is ALL (allow everything) mark as WARN as well
  if echo "$command_spec" | grep -Eiq '(^|[[:space:]])ALL($|[[:space:]])'; then
    verdict="WARN"
  fi

  # print row with color
  if [ "$verdict" = "OK" ]; then
    printf "%-30s | %-25s | %-50s | %b\n" "$user_spec" "$runas" "$command_spec" "${GREEN}[OK]${RESET}"
  else
    printf "%-30s | %-25s | %-50s | %b\n" "$user_spec" "$runas" "$command_spec" "${YELLOW}[WARN]${RESET}"
  fi

done < "$TMP_RULES"

rm -f "$TMP_RULES"

echo
echo "Notes and recommendations:"
echo "  - Prefer rules of the form: alice HOST = (serviceuser) /usr/bin/specific-command"
echo "  - Avoid rules that allow ALL commands as root, e.g.: joe ALL=(ALL) ALL  -> Replace with least-privilege entries."
echo "  - Use Runas_Alias or explicit non-root users as target run-as user where possible."
echo "  - Always edit /etc/sudoers with visudo to avoid syntax errors."
echo "Example (least privilege):"
echo "  # Allow backup user to run the backup script as 'backup' user"
echo "  backup_admin ALL=(backup) /usr/local/sbin/backup-run.sh"

ask_and_apply "R40 : Restreindre sudo à commandes précises (à éditer manuellement)" "visudo"


# ---------------------------------------------------------------------------
# [R41] Check: Limit use of commands requiring EXEC (avoid ALL / negative lists)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R41] Check: Limit use of commands requiring EXEC (no ALL + negative rules)"

# Colors (reuse if already defined in main script)
GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

SUDO_FILES=(/etc/sudoers /etc/sudoers.d/*)

# Collect candidate lines (human-readable): ignore comments and Defaults/Alias lines
TMP=$(mktemp)
for f in "${SUDO_FILES[@]}"; do
  [ -r "$f" ] || continue
  if [ -f "$f" ]; then
    sed -n 's/\t/ /g; s/^[[:space:]]*//; /^#/d; /^$/d; /^Defaults/Id; /^Cmnd_Alias/Id; /^User_Alias/Id; /^Runas_Alias/Id; /^Host_Alias/Id; p' "$f" >> "$TMP"
  fi
done

printf "%-45s | %-60s | %-10s\n" "Source (file:line)" "Rule excerpt" "Alert"
printf "%-45s-+-%-60s-+-%-10s\n" "---------------------------------------------" "------------------------------------------------------------" "----------"

# Heuristics to detect problematic rules:
#  - rules containing 'ALL' on command side and a negative exception like '!/bin/sh' (pattern 'ALL,!...')
#  - rules that explicitly include 'EXEC' token
#  - rules that use 'ALL = ALL' or similar allowing everything
#  - rules that allow ALL commands as root (implicit runas root + ALL)
lineno=0
while IFS= read -r line; do
  lineno=$((lineno+1))
  # Skip lines that don't look like "user host = (...) cmds" heuristically
  if ! echo "$line" | grep -q "="; then
    continue
  fi

  file_label="mixed" # we don't track original file here; fetch file:line by scanning files instead
  # Try to find the exact source file and line for better reporting
  src_info=$(grep -nF --line-number -m1 -F "$line" /etc/sudoers /etc/sudoers.d/* 2>/dev/null | head -n1)
  if [ -n "$src_info" ]; then
    file_label=$(echo "$src_info" | sed 's/:.*//')":"$(echo "$src_info" | sed 's/^[^:]*://; s/:.*//')
  else
    file_label="(unknown)"
  fi

  # Normalize whitespace
  rule=$(echo "$line" | tr -s ' ')

  alert=""
  # Detect explicit EXEC: token (some sudo builds/environments use tags like EXEC:)
  if echo "$rule" | grep -qi "EXEC:"; then
    alert="EXEC token"
  fi

  # Detect patterns like "ALL,!" or "ALL,!/bin/sh" on command side
  # We consider the right-hand side of '=' as commandspec
  rhs=$(echo "$rule" | awk -F'=' '{print $2}' | sed 's/^[[:space:]]*//')
  if echo "$rhs" | grep -Eq '(^|[[:space:],])ALL([[:space:],]|$)'; then
    # if there's also a negation !something -> problematic
    if echo "$rhs" | grep -q '!/'; then
      if [ -z "$alert" ]; then alert="ALL + negation"; else alert="$alert, ALL+!"; fi
    else
      # Allow reporting of ALL with no negation as overly permissive
      if [ -z "$alert" ]; then alert="ALL (overly permissive)"; else alert="$alert, ALL"; fi
    fi
  fi

  # Detect implicit root runas (no (runas) present) -> defaults to root
  if ! echo "$rhs" | grep -q "("; then
    # if commandspec allows ALL or many commands, flag
    if echo "$rhs" | grep -Eq '(^|[[:space:]])ALL($|[[:space:]])' || echo "$rhs" | grep -Eq '[*?]'; then
      if [ -z "$alert" ]; then alert="implicit root + ALL"; else alert="$alert, implicit-root"; fi
    fi
  fi

  # Detect negative-only rules (rule begins with user host = !/something ...)
  if echo "$rhs" | grep -Eq '(^|[[:space:]])!/'; then
    if [ -z "$alert" ]; then alert="negative-list used"; else alert="$alert, negative-list"; fi
  fi

  if [ -n "$alert" ]; then
    printf "%-45s | %-60s | %b\n" "$file_label" "$(echo "$rule" | sed -n '1,1p' | cut -c1-60)" "${YELLOW}[WARN]${RESET} $alert"
  fi
done < "$TMP"

rm -f "$TMP"

echo
echo "Summary and recommendations:"
echo "  - Avoid negative lists (e.g. 'ALL, !/bin/sh'). They are trivially bypassable."
echo "  - Avoid rules that grant 'ALL' on the command side. Prefer explicit allowlists:"
echo "      user HOST = (runas) /usr/bin/specific-command, /usr/bin/another-command"
echo "  - If a command can spawn sub-shells or execute arbitrary binaries, do not grant it via sudo."
echo "  - Prefer specifying a non-root runas account when possible, e.g. (backup) instead of (root)."
echo "  - Use 'Defaults noexec' globally and per-command tags where appropriate, but do not rely solely on it."
echo "  - Test sudoers changes with 'visudo -c' before deployment."
echo
echo "If you want, I can also:"
echo "  - generate a sanitized list of 'dangerous' rules to review,"
echo "  - or produce example whitelist replacements for each flagged rule (interactive mode)."

ask_and_apply "R41 : Vérifier sudoers (éviter ALL) ?" "visudo -c"


# ---------------------------------------------------------------------------
# [R42] Check: Ban negations in sudo command specifications
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R42] Check: No negations in sudoers command specs"

SUDO_FILES=(/etc/sudoers /etc/sudoers.d/*)

found=0
for f in "${SUDO_FILES[@]}"; do
  [ -r "$f" ] || continue
  if [ -f "$f" ]; then
    while IFS= read -r line; do
      clean=$(echo "$line" | sed 's/^[[:space:]]*//')
      # Ignorer commentaires, Defaults, Alias, vides
      if echo "$clean" | grep -Eq '^(#|Defaults|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|$)'; then
        continue
      fi
      # Vérifier présence d'une négation '!'
      if echo "$clean" | grep -q "!"; then
        found=1
        echo -e "  ${YELLOW}[WARN]${RESET} Negation found in $f :"
        echo "      $clean"
      fi
    done < "$f"
  fi
done

if [ $found -eq 0 ]; then
  echo -e "  ${GREEN}[OK]${RESET} No sudoers rules with negations found"
fi

echo
echo "Recommendation:"
echo "  - Remove all '!' negations from sudoers rules."
echo "  - Replace them with explicit allowlists of permitted commands."
echo "  - Example bad:  user ALL=(ALL) ALL,!/bin/sh"
echo "    Example good: user ALL=(ALL) /usr/bin/apt-get, /usr/bin/systemctl restart nginx"

ask_and_apply "R42 : Vérifier absence de '!' dans sudoers ?" "grep -R '!' /etc/sudoers* || true"


# ---------------------------------------------------------------------------
# [R43] Check: Specify arguments in sudoers command specifications
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R43] Check: Commands in sudoers should specify arguments and avoid wildcards"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

SUDO_FILES=(/etc/sudoers /etc/sudoers.d/*)
TMP=$(mktemp)

# Collect candidate lines (ignore comments, Defaults, and Alias lines)
for f in "${SUDO_FILES[@]}"; do
  [ -r "$f" ] || continue
  if [ -f "$f" ]; then
    # normalize tabs/spaces, remove leading whitespace, drop comments and irrelevant lines
    sed -n 's/\t/ /g; s/^[[:space:]]*//; /^#/d; /^$/d; /^Defaults/Id; /^Cmnd_Alias/Id; /^User_Alias/Id; /^Runas_Alias/Id; /^Host_Alias/Id; p' "$f" >> "$TMP"
  fi
done

printf "%-45s | %-12s | %-8s | %-50s\n" "Source (file:line)" "User_spec" "Alert" "Excerpt"
printf "%-45s-+-%-12s-+-%-8s-+-%-50s\n" "---------------------------------------------" "------------" "--------" "--------------------------------------------------"

lineno=0
while IFS= read -r raw; do
  lineno=$((lineno+1))
  line="$raw"
  # skip lines without '='
  if ! echo "$line" | grep -q "="; then
    continue
  fi

  # try to find source file and real line number for message
  src=$(grep -nF --line-number -m1 -F "$line" /etc/sudoers /etc/sudoers.d/* 2>/dev/null | head -n1)
  if [ -n "$src" ]; then
    file_label=$(echo "$src" | awk -F: '{print $1":"$2}')
  else
    file_label="(unknown)"
  fi

  # split left and right of '='
  left=$(echo "$line" | awk -F= '{print $1}' | sed 's/[[:space:]]*$//')
  right=$(echo "$line" | awk -F= '{print $2}' | sed 's/^[[:space:]]*//')

  # remove runas (...) if present to isolate command list
  if echo "$right" | grep -q "("; then
    cmdpart=$(echo "$right" | sed -E 's/^[^(]*\)[[:space:]]*//')
  else
    cmdpart="$right"
  fi

  # split commands by comma, iterate
  IFS=',' read -ra CMDS <<< "$cmdpart"
  alert_msgs=()
  for cmd in "${CMDS[@]}"; do
    cmd_trim=$(echo "$cmd" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    # skip empty tokens
    [ -z "$cmd_trim" ] && continue

    # 1) wildcard usage detection
    if echo "$cmd_trim" | grep -q '[\*\?\[]'; then
      alert_msgs+=("wildcard")
      continue
    fi

    # 2) check for presence of explicit arguments:
    #    - If command contains a space -> has args (good)
    #    - If command ends with "" (i.e. specified empty args) -> good
    #    - If command is only a path (no args and no "" present) -> suggest using ""
    if echo "$cmd_trim" | grep -qE '^".*"$'; then
      # command specified entirely in quotes (rare), treat as explicit
      continue
    fi

    if echo "$cmd_trim" | grep -q ' ";' >/dev/null 2>&1; then
      continue
    fi

    if echo "$cmd_trim" | grep -q '""'; then
      # explicit empty string for args -> OK
      continue
    fi

    # If command contains whitespace (path + args)
    if echo "$cmd_trim" | grep -q '[[:space:]]'; then
      # explicit args present -> OK
      continue
    fi

    # At this point cmd_trim is a bare command path (no explicit args) -> ANSSI expects "" to indicate no args
    # but many sudoers use bare paths; still we flag to encourage "" usage
    alert_msgs+=("no-args-specified")
  done

  # aggregate alert
  if [ "${#alert_msgs[@]}" -gt 0 ]; then
    # unique alerts
    uniq_alert=$(printf "%s\n" "${alert_msgs[@]}" | sort -u | tr '\n' ',' | sed 's/,$//')
    printf "%-45s | %-12s | %b%-8s%b | %-50s\n" "$file_label" "$left" "${YELLOW}" "$uniq_alert" "${RESET}" "$(echo "$cmdpart" | cut -c1-50)"
  fi

done < "$TMP"

rm -f "$TMP"

echo
echo "Recommendations:"
echo "  - Avoid wildcards (*, ?, [...] ) in command specifications."
echo "  - If a command must accept no arguments, indicate this explicitly with an empty string:"
echo "        user HOST = /usr/bin/dmesg \"\""
echo "  - Prefer specifying precise allowed arguments instead of bare paths when possible."
echo "  - Avoid granting editors or interactive shells. Use sudoedit for file editing:"
echo "        user HOST = (root) sudoedit /path/to/file"
echo "  - Test sudoers syntax with: visudo -c"

ask_and_apply "R43 : Restreindre wildcards sudo ?" "echo 'Modifier sudoers manuellement recommandé'"


# ---------------------------------------------------------------------------
# [R44] Check: Secure file editing must use sudoedit, not editors directly
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R44] Check: Editing files via sudo must be done with sudoedit"

SUDO_FILES=(/etc/sudoers /etc/sudoers.d/*)
found=0

for f in "${SUDO_FILES[@]}"; do
  [ -r "$f" ] || continue
  if [ -f "$f" ]; then
    while IFS= read -r line; do
      clean=$(echo "$line" | sed 's/^[[:space:]]*//')
      # Ignorer commentaires, lignes vides, Defaults et Alias
      if echo "$clean" | grep -Eq '^(#|$|Defaults|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)'; then
        continue
      fi
      # Détecter si des éditeurs sont autorisés directement
      if echo "$clean" | grep -Eq '(vi|vim|nano|emacs|gedit)'; then
        found=1
        echo -e "  ${YELLOW}[WARN]${RESET} Insecure editor found in $f :"
        echo "      $clean"
      fi
    done < "$f"
  fi
done

if [ $found -eq 0 ]; then
  echo -e "  ${GREEN}[OK]${RESET} No insecure editors found in sudoers (sudoedit recommended)."
fi

echo
echo "Recommendation:"
echo "  - Do not allow editors (vi, vim, nano, etc.) to run directly via sudo."
echo "  - Use sudoedit instead, which edits a temporary copy of the file as the invoking user"
echo "    and then replaces the target file with root privileges."
echo "  - Example good rule:"
echo "        user ALL=(root) sudoedit /etc/ssh/sshd_config"

ask_and_apply "R44 : Utiliser sudoedit ?" "echo 'Modifier sudoers manuellement recommandé'"


# ---------------------------------------------------------------------------
# [R45] Check: AppArmor profiles should be active and in enforce mode
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R45] Check: AppArmor profiles activation and enforce mode"

if command -v aa-status &>/dev/null; then
    output=$(aa-status 2>/dev/null)
    if echo "$output" | grep -q "apparmor module is loaded"; then
        echo -e "  ${GREEN}[OK]${RESET} AppArmor kernel module is loaded"
        
        profiles_loaded=$(echo "$output" | grep "profiles are loaded" | awk '{print $1}')
        enforce_count=$(echo "$output" | grep "profiles are in enforce mode" | awk '{print $1}')
        complain_count=$(echo "$output" | grep "profiles are in complain mode" | awk '{print $1}')
        unconfined=$(echo "$output" | grep "processes are unconfined but have a profile defined" | awk '{print $1}')

        echo "  Profiles loaded     : $profiles_loaded"
        echo "  Profiles enforced   : $enforce_count"
        echo "  Profiles complain   : $complain_count"
        echo "  Unconfined process  : $unconfined"

        if [ "$enforce_count" -eq 0 ]; then
            echo -e "  ${YELLOW}[WARN]${RESET} No profiles are in enforce mode"
            echo "      => Activate profiles with: aa-enforce /etc/apparmor.d/*"
        elif [ "$complain_count" -gt 0 ]; then
            echo -e "  ${YELLOW}[WARN]${RESET} Some profiles are in complain mode"
            echo "      => Switch them to enforce with: aa-enforce <profile>"
        else
            echo -e "  ${GREEN}[OK]${RESET} All active profiles are enforced"
        fi

    else
        echo -e "  ${YELLOW}[WARN]${RESET} AppArmor module not loaded"
        echo "      => Enable AppArmor in your kernel and boot parameters"
    fi
else
    echo -e "  ${YELLOW}[WARN]${RESET} Tool 'aa-status' not installed"
    echo "      Install it with: apt install apparmor-utils"
fi

echo
echo "Recommendation:"
echo "  - Ensure AppArmor is enabled at boot (GRUB: add 'apparmor=1 security=apparmor')."
echo "  - Verify all shipped profiles are loaded in enforce mode:"
echo "        aa-status"
echo "        aa-enforce /etc/apparmor.d/*"
echo "  - Review profiles in /etc/apparmor.d/ and adjust as needed."

ask_and_apply "R45 : Passer AppArmor en enforce ?" "aa-enforce /etc/apparmor.d/*"


# ---------------------------------------------------------------------------
# [R46] Check: SELinux should be enforcing with targeted policy
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R46] Check: SELinux enforcing + targeted policy"

if command -v sestatus &>/dev/null; then
    output=$(sestatus 2>/dev/null)

    if echo "$output" | grep -q "enabled"; then
        echo -e "  ${GREEN}[OK]${RESET} SELinux is enabled"
    else
        echo -e "  ${YELLOW}[WARN]${RESET} SELinux is not enabled"
        echo "      => Enable SELinux by setting SELINUX=enforcing in /etc/selinux/config"
    fi

    mode=$(echo "$output" | grep "Current mode:" | awk '{print $3}')
    if [ "$mode" = "enforcing" ]; then
        echo -e "  ${GREEN}[OK]${RESET} SELinux mode is enforcing"
    else
        echo -e "  ${YELLOW}[WARN]${RESET} SELinux mode is $mode (expected enforcing)"
        echo "      => Edit /etc/selinux/config and set SELINUX=enforcing"
    fi

    policy=$(echo "$output" | grep "Loaded policy name:" | awk '{print $4}')
    if [ "$policy" = "targeted" ] || [ "$policy" = "default" ]; then
        echo -e "  ${GREEN}[OK]${RESET} SELinux policy is $policy"
    else
        echo -e "  ${YELLOW}[WARN]${RESET} SELinux policy is $policy (expected targeted)"
        echo "      => Edit /etc/selinux/config and set SELINUXTYPE=targeted"
    fi

else
    echo -e "  ${YELLOW}[WARN]${RESET} 'sestatus' not found – SELinux tools not installed"
    echo "      Install with: apt install selinux-basics selinux-utils"
fi

echo
echo "Recommendation:"
echo "  - Edit /etc/selinux/config:"
echo "        SELINUX=enforcing"
echo "        SELINUXTYPE=targeted"
echo "  - If SELinux was disabled before, relabel filesystem on next boot:"
echo "        fixfiles onboot"
echo "  - Reload policy if needed:"
echo "        semodule -R"
echo "  - Reboot to fully apply changes."

ask_and_apply "R46 : Activer SELinux (si dispo) ?" "apt install -y selinux-utils && echo 'SELINUX=enforcing' > /etc/selinux/config"


# ---------------------------------------------------------------------------
# [R47] Check: Confine non-privileged interactive users with SELinux user mapping
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R47] Check: SELinux user confinement for interactive users"

if command -v semanage &>/dev/null; then
    mappings=$(semanage login -l 2>/dev/null | awk 'NR>1 {print $1, $2, $3, $4}')
    if [ -n "$mappings" ]; then
        echo "  Current SELinux login mappings:"
        printf "%-20s | %-20s | %-20s | %-20s\n" "Linux User" "SELinux User" "MLS/MCS Range" "Service"
        printf "%-20s-+-%-20s-+-%-20s-+-%-20s\n" "--------------------" "--------------------" "--------------------" "--------------------"
        echo "$mappings" | while read -r user seluser mls svc; do
            if [ "$seluser" = "unconfined_u" ]; then
                echo -e "  ${YELLOW}[WARN]${RESET} $user is mapped to unconfined_u (not confined)"
            else
                echo -e "  ${GREEN}[OK]${RESET} $user is mapped to confined SELinux user: $seluser"
            fi
        done
    else
        echo -e "  ${YELLOW}[WARN]${RESET} No SELinux user mappings found"
    fi
else
    echo -e "  ${YELLOW}[WARN]${RESET} 'semanage' not available – install policycoreutils"
    echo "      Install with: apt install policycoreutils selinux-utils"
fi

echo
echo "Recommendation:"
echo "  - Map interactive users to confined SELinux users instead of 'unconfined_u'."
echo "  - Example: confine user 'alice' to SELinux user 'user_u':"
echo "        usermod -Z user_u alice"
echo "  - Review mappings with:"
echo "        semanage login -l"

ask_and_apply "R47 : Mapper utilisateurs SELinux confinés ?" "echo 'Ex: usermod -Z user_u alice'"


# ---------------------------------------------------------------------------
# [R48] Check: SELinux boolean variables for stricter security
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R48] Check: SELinux security booleans"

if command -v getsebool &>/dev/null; then
    declare -A BOOLEANS=(
        [allow_execheap]="off"
        [allow_execmem]="off"
        [allow_execstack]="off"
        [secure_mode_insmod]="on"
        [ssh_sysadm_login]="off"
    )

    for bool in "${!BOOLEANS[@]}"; do
        expected="${BOOLEANS[$bool]}"
        if getsebool -a 2>/dev/null | grep -q "^$bool"; then
            current=$(getsebool $bool | awk '{print $3}')
            if [ "$current" = "$expected" ]; then
                echo -e "  ${GREEN}[OK]${RESET} $bool = $current (compliant)"
            else
                echo -e "  ${YELLOW}[WARN]${RESET} $bool = $current (expected $expected)"
                echo "      => Fix with: setsebool -P $bool $expected"
            fi
        else
            echo -e "  ${YELLOW}[WARN]${RESET} SELinux boolean '$bool' not found in this policy"
        fi
    done
else
    echo -e "  ${YELLOW}[WARN]${RESET} 'getsebool' not available – install selinux-utils"
    echo "      On Debian/Ubuntu: apt install selinux-utils"
fi

echo
echo "Recommendation:"
echo "  - Enforce stricter SELinux policies with:"
echo "        setsebool -P allow_execheap off"
echo "        setsebool -P allow_execmem off"
echo "        setsebool -P allow_execstack off"
echo "        setsebool -P secure_mode_insmod on"
echo "        setsebool -P ssh_sysadm_login off"
echo "  - List all available booleans with:"
echo "        getsebool -a"
echo "        semanage boolean -l"

ask_and_apply "R48 : Configurer SELinux booleans ?" "echo 'Ex: setsebool -P allow_execmem off'"


# ---------------------------------------------------------------------------
# [R49] Check: Remove SELinux policy debugging tools (production systems)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R49] Check: SELinux policy debugging tools must not be installed"

# Check service
if systemctl list-unit-files | grep -q setroubleshootd; then
    if systemctl is-enabled setroubleshootd &>/dev/null; then
        echo -e "  ${YELLOW}[WARN]${RESET} Service 'setroubleshootd' is enabled"
        echo "      => Disable with: systemctl disable --now setroubleshootd"
    else
        echo -e "  ${GREEN}[OK]${RESET} Service 'setroubleshootd' is not enabled"
    fi
else
    echo -e "  ${GREEN}[OK]${RESET} Service 'setroubleshootd' not installed"
fi

# Check packages
PKGS=(setroubleshoot setroubleshoot-server setroubleshoot-plugins)
for pkg in "${PKGS[@]}"; do
    if dpkg -l | grep -q "^ii  $pkg"; then
        echo -e "  ${YELLOW}[WARN]${RESET} Package '$pkg' is installed"
        echo "      => Remove with: apt purge $pkg"
    else
        echo -e "  ${GREEN}[OK]${RESET} Package '$pkg' not installed"
    fi
done

echo
echo "Recommendation:"
echo "  - On production systems, SELinux debugging tools must be removed."
echo "  - Disable and purge setroubleshootd and related packages:"
echo "        systemctl disable --now setroubleshootd"
echo "        apt purge setroubleshoot setroubleshoot-server setroubleshoot-plugins"

ask_and_apply "R49 : Supprimer outils debug SELinux ?" "apt purge -y setroubleshoot*"


# ---------------------------------------------------------------------------
# [R50] Check: Restrict access to sensitive files and directories
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R50] Check: Restrict access to sensitive files and directories"

SENSITIVE_FILES=(
    "/etc/shadow"
    "/etc/gshadow"
    "/root/.ssh"
    "/root/.ssh/id_rsa"
    "/root/.ssh/id_dsa"
    "/root/.ssh/id_ecdsa"
    "/root/.ssh/id_ed25519"
)

for file in "${SENSITIVE_FILES[@]}"; do
    if [ -e "$file" ]; then
        owner=$(stat -c "%U" "$file")
        group=$(stat -c "%G" "$file")
        perms=$(stat -c "%a" "$file")

        # Check ownership
        if [ "$owner" != "root" ] && [[ "$file" == /etc/* ]]; then
            echo -e "  ${YELLOW}[WARN]${RESET} $file is owned by $owner (expected root)"
        fi

        # Check group and permissions
        case "$file" in
            /etc/shadow|/etc/gshadow)
                if [ "$perms" -gt 640 ]; then
                    echo -e "  ${YELLOW}[WARN]${RESET} $file has too permissive rights ($perms)"
                    echo "      => Fix with: chmod 640 $file"
                else
                    echo -e "  ${GREEN}[OK]${RESET} $file permissions are $perms"
                fi
                ;;
            *.ssh/id_*)
                if [ "$perms" -gt 600 ]; then
                    echo -e "  ${YELLOW}[WARN]${RESET} Private key $file has too permissive rights ($perms)"
                    echo "      => Fix with: chmod 600 $file"
                else
                    echo -e "  ${GREEN}[OK]${RESET} $file permissions are $perms"
                fi
                ;;
            *.ssh)
                if [ "$perms" -gt 700 ]; then
                    echo -e "  ${YELLOW}[WARN]${RESET} Directory $file has too permissive rights ($perms)"
                    echo "      => Fix with: chmod 700 $file"
                else
                    echo -e "  ${GREEN}[OK]${RESET} $file permissions are $perms"
                fi
                ;;
        esac
    else
        echo -e "  ${GREEN}[OK]${RESET} $file not present (skip)"
    fi
done

echo
echo "Recommendation:"
echo "  - System-sensitive files (/etc/shadow, /etc/gshadow) must be owned by root with 640 or stricter."
echo "  - SSH private keys must be owned by their user with 600 permissions."
echo "  - .ssh directories must be 700."
echo "  - Only the owning service/user or root should have access."

ask_and_apply "R50 : Vérifier permissions fichiers sensibles ?" "ls -l /etc/shadow /etc/gshadow"


# ---------------------------------------------------------------------------
# [R51] Check: Replace default secrets and fix access rights immediately after installation
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R51] Check: Default secrets and access rights must be replaced after installation"

# 1. Check if root has an empty password
if sudo grep -q '^root::' /etc/shadow; then
    echo -e "  ${YELLOW}[WARN]${RESET} Root account has no password set!"
    echo "      => Set a strong password with: passwd root"
else
    echo -e "  ${GREEN}[OK]${RESET} Root account has a password configured"
fi

# 2. Check for default SSH host keys (Debian weak keys issue from 2008)
if [ -d /etc/ssh ]; then
    for key in /etc/ssh/ssh_host_*; do
        if [ -f "$key" ]; then
            perms=$(stat -c "%a" "$key")
            if [ "$perms" -gt 600 ]; then
                echo -e "  ${YELLOW}[WARN]${RESET} SSH host key $key has insecure permissions ($perms)"
                echo "      => Fix with: chmod 600 $key"
            fi
        fi
    done
    echo -e "  ${GREEN}[OK]${RESET} SSH host keys checked"
fi

# 3. Check for presence of default SSL/TLS private key directories
if [ -d /etc/ssl/private ]; then
    perms=$(stat -c "%a" /etc/ssl/private)
    if [ "$perms" -gt 700 ]; then
        echo -e "  ${YELLOW}[WARN]${RESET} /etc/ssl/private has too permissive rights ($perms)"
        echo "      => Fix with: chmod 700 /etc/ssl/private"
    else
        echo -e "  ${GREEN}[OK]${RESET} /etc/ssl/private permissions are $perms"
    fi
fi

echo
echo "Recommendation:"
echo "  - Replace all default or vendor-provided secrets (passwords, SSH keys, SSL certificates)."
echo "  - Ensure root and service accounts have unique, strong passwords or keys."
echo "  - Regenerate SSH host keys after installation with:"
echo "        dpkg-reconfigure openssh-server"
echo "  - Protect private key directories (e.g. /etc/ssl/private) with root-only access (700)."
echo "  - Check /etc/shadow and /etc/gshadow to ensure no empty or weak passwords."

ask_and_apply "R51 : Régénérer clés SSH ?" "dpkg-reconfigure openssh-server"


# ---------------------------------------------------------------------------
# [R52] Check: Restrict access to sockets and named pipes
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R52] Check: Restrict access to sockets and named pipes"

# 1. Vérifier les droits des répertoires sensibles
DIRS=("/tmp" "/var/tmp" "/dev/shm" "/run" "/var/run")

for d in "${DIRS[@]}"; do
    if [ -d "$d" ]; then
        perms=$(stat -c "%a" "$d")
        owner=$(stat -c "%U" "$d")
        if [ "$perms" -gt 1777 ]; then
            echo -e "  ${YELLOW}[WARN]${RESET} Directory $d has too permissive rights ($perms)"
            echo "      => Fix with: chmod 1777 $d"
        else
            echo -e "  ${GREEN}[OK]${RESET} Directory $d permissions are $perms (expected 1777 or stricter)"
        fi
        if [ "$owner" != "root" ]; then
            echo -e "  ${YELLOW}[WARN]${RESET} Directory $d is not owned by root (owner=$owner)"
            echo "      => Fix with: chown root:root $d"
        fi
    fi
done

# 2. Vérifier les sockets UNIX avec ss
if command -v ss &>/dev/null; then
    echo "  Checking UNIX sockets with ss..."
    ss -xp | awk 'NR>1 {print $5}' | while read -r sock; do
        if [ -S "$sock" ]; then
            perms=$(stat -c "%a" "$sock")
            if [ "$perms" -gt 770 ]; then
                echo -e "  ${YELLOW}[WARN]${RESET} Socket $sock has weak permissions ($perms)"
                echo "      => Restrict with: chmod 770 $sock"
            fi
        fi
    done
else
    echo -e "  ${YELLOW}[WARN]${RESET} 'ss' command not found, cannot check UNIX sockets"
fi

# 3. Vérifier les pipes nommées (FIFO)
find / -type p 2>/dev/null | while read -r fifo; do
    perms=$(stat -c "%a" "$fifo")
    if [ "$perms" -gt 660 ]; then
        echo -e "  ${YELLOW}[WARN]${RESET} FIFO $fifo has weak permissions ($perms)"
        echo "      => Restrict with: chmod 660 $fifo"
    fi
done

echo
echo "Recommendation:"
echo "  - Ensure IPC directories (/tmp, /var/tmp, /dev/shm, /run) are root-owned and 1777."
echo "  - Restrict sockets to owner/group only (chmod 770)."
echo "  - Restrict pipes (FIFO) to 660 or stricter."
echo "  - Regularly audit with:"
echo "        ss -xp"
echo "        ipcs -a"
echo "        ls -l /dev/shm"

ask_and_apply "R52 : Restreindre accès sockets/pipes ?" "chmod 770 /run/systemd/notify"


# ---------------------------------------------------------------------------
# [R53] Check: Avoid files or directories without user/group ownership
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R53] Check: Avoid files or directories without user/group ownership"

# 1. Rechercher les fichiers sans utilisateur ou groupe
orphans=$(find / -xdev \( -nouser -o -nogroup \) -ls 2>/dev/null)

if [ -n "$orphans" ]; then
    echo -e "  ${YELLOW}[WARN]${RESET} Found files or directories without valid user/group:"
    echo "$orphans"
    echo
    echo "  Recommendation:"
    echo "    - Identify each file and decide whether to delete or reassign ownership."
    echo "    - Example fix: chown root:root <file>"
else
    echo -e "  ${GREEN}[OK]${RESET} No files or directories without valid user/group found"
fi

# 2. Vérifier que les répertoires en écriture pour tous ont bien le sticky bit
dirs=$(find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null)

if [ -n "$dirs" ]; then
    echo -e "  ${YELLOW}[WARN]${RESET} World-writable directories without sticky bit detected:"
    echo "$dirs"
    echo
    echo "  Recommendation:"
    echo "    - Apply sticky bit with: chmod +t <directory>"
else
    echo -e "  ${GREEN}[OK]${RESET} All world-writable directories have sticky bit set"
fi

ask_and_apply "R53 : Vérifier fichiers sans owner ?" "find / -nouser -o -nogroup 2>/dev/null"


# ---------------------------------------------------------------------------
# [R54] Check: Sticky bit on world-writable directories
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R54] Check: Sticky bit on world-writable directories"

# 1. Répertoires inscriptibles par tous mais sans sticky bit
no_sticky=$(find / -xdev -type d \( -perm -0002 -a \! -perm -1000 \) -ls 2>/dev/null)

if [ -n "$no_sticky" ]; then
    echo -e "  ${YELLOW}[WARN]${RESET} World-writable directories without sticky bit:"
    echo "$no_sticky"
    echo
    echo "  Recommendation:"
    echo "    - Apply sticky bit with: chmod +t <directory>"
else
    echo -e "  ${GREEN}[OK]${RESET} All world-writable directories have sticky bit set"
fi

# 2. Répertoires inscriptibles par tous dont le propriétaire n’est pas root
not_root=$(find / -xdev -type d -perm -0002 -a \! -uid 0 -ls 2>/dev/null)

if [ -n "$not_root" ]; then
    echo -e "  ${YELLOW}[WARN]${RESET} World-writable directories not owned by root:"
    echo "$not_root"
    echo
    echo "  Recommendation:"
    echo "    - Change owner to root: chown root:root <directory>"
else
    echo -e "  ${GREEN}[OK]${RESET} All world-writable directories are owned by root"
fi

ask_and_apply "R54 : Sticky bit sur répertoires publics ?" "chmod +t /tmp /var/tmp /dev/shm"


# ---------------------------------------------------------------------------
# [R55] Check: Separate per-user / per-app temporary directories
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R55] Check: Separate temp dirs for users/applications"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# 1) Check PAM configuration for pam_mktemp and pam_namespace in session stack
PAM_FILES=(/etc/pam.d/common-session /etc/pam.d/common-session-noninteractive /etc/pam.d/login /etc/pam.d/sshd  /etc/pam.d/lightdm 2>/dev/null)
found_mktemp=0
found_namespace=0

echo "Checking PAM session configuration for pam_mktemp / pam_namespace..."
for f in /etc/pam.d/*; do
  [ -r "$f" ] || continue
  if grep -Eqs 'pam_mktemp.so' "$f"; then
    echo -e "  ${GREEN}[OK]${RESET} pam_mktemp present in $f"
    found_mktemp=1
  fi
  if grep -Eqs 'pam_namespace.so' "$f"; then
    echo -e "  ${GREEN}[OK]${RESET} pam_namespace present in $f"
    found_namespace=1
  fi
done

if [ $found_mktemp -eq 0 ]; then
  echo -e "  ${YELLOW}[WARN]${RESET} pam_mktemp not found in PAM session stacks"
  echo "      => Consider installing/configuring pam_mktemp to create per-user temp dirs"
fi
if [ $found_namespace -eq 0 ]; then
  echo -e "  ${YELLOW}[WARN]${RESET} pam_namespace not found in PAM session stacks"
  echo "      => Consider pam_namespace if you need stronger namespace isolation for /tmp"
fi

# 2) Check common systemd services for PrivateTmp=true (helps isolate /tmp per service)
echo
echo "Checking some common systemd services for PrivateTmp=yes (service-level temp isolation)..."
SERVICES_TO_CHECK=("ssh.service" "sshd.service" "apache2.service" "nginx.service" "mysql.service" "postgresql.service")
for svc in "${SERVICES_TO_CHECK[@]}"; do
  if systemctl list-unit-files --type=service | grep -q "^${svc}"; then
    val=$(systemctl show -p PrivateTmp --value "$svc" 2>/dev/null || echo "")
    if [ "$val" = "yes" ]; then
      echo -e "  ${GREEN}[OK]${RESET} $svc has PrivateTmp=yes"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} $svc has PrivateTmp=$val (recommend PrivateTmp=yes where appropriate)"
      echo "      => Enable via drop-in override: mkdir -p /etc/systemd/system/$svc.d && echo -e \"[Service]\nPrivateTmp=yes\" > /etc/systemd/system/$svc.d/tmp.conf && systemctl daemon-reload && systemctl restart $svc"
    fi
  fi
done

# 3) Detect world-writable files and directories (might be noisy). Limit search to filesystem root for speed.
echo
echo "Scanning for world-writable files and directories (may take time)..."
# Directories world-writable
ww_dirs=$(find / -xdev -type d -perm -0002 2>/dev/null | head -n 200)
if [ -n "$ww_dirs" ]; then
  echo -e "  ${YELLOW}[WARN]${RESET} World-writable directories (sample):"
  echo "$ww_dirs" | sed -n '1,50p' | sed 's/^/    /'
  echo "  ... (run: find / -xdev -type d -perm -0002 -ls  to list all)"
  echo "  Recommendation: ensure such directories have sticky bit set (chmod +t DIR) and are owned by root when possible"
else
  echo -e "  ${GREEN}[OK]${RESET} No world-writable directories found (under /)"
fi

# Files world-writable (rare but possible)
ww_files=$(find / -xdev -type f -perm -0002 2>/dev/null | head -n 200)
if [ -n "$ww_files" ]; then
  echo -e "  ${YELLOW}[WARN]${RESET} World-writable files (sample):"
  echo "$ww_files" | sed -n '1,50p' | sed 's/^/    /'
  echo "  ... (run: find / -xdev -type f -perm -0002 -ls  to list all)"
  echo "  Recommendation: eliminate world-writable files; assign to dedicated group if shared write needed"
else
  echo -e "  ${GREEN}[OK]${RESET} No world-writable files found (under /)"
fi

# 4) Suggest per-user /tmp via pam_mktemp or systemd user tmpdirs
echo
echo "Notes and recommendations:"
echo "  - Use pam_mktemp (or pam_namespace) to create per-session/per-user temporary directories."
echo "      Example PAM entry (add to common-session): session optional pam_mktemp.so umask=0077"
echo "  - For services, prefer systemd's PrivateTmp=yes where it fits the service model."
echo "  - Avoid relying on a single global /tmp writable by all users: prefer per-user tmp or directories with sticky bit and root ownership."
echo "  - If multiple processes need shared temporary space, create a dedicated group and directory with group write and restrictive ACLs."
echo
echo "Commands for admins:"
echo "  - Find all world-writable directories: find / -xdev -type d -perm -0002 -ls"
echo "  - Apply sticky bit: chmod +t <dir>"
echo "  - Create pam override for pam_mktemp: add 'session optional pam_mktemp.so umask=0077' to /etc/pam.d/common-session (use visudo-like care for PAM files)"

ask_and_apply "R55 : PAM mktemp/namespace pour /tmp privés ?" "echo 'session optional pam_mktemp.so umask=0077' >> /etc/pam.d/common-session"


# ---------------------------------------------------------------------------
# [R56] Check: Avoid executables with setuid / setgid bits unless trusted
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R56] Check: setuid / setgid executables"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Header
printf "%-8s | %-8s | %-15s | %-60s\n" "Type" "Perms" "Owner:Group" "Path (package)"
printf "%-8s-+-%-8s-+-%-15s-+-%-60s\n" "--------" "--------" "---------------" "------------------------------------------------------------"

# Find setuid/setgid files (may be slow). Limit to real files and skip virtual filesystems.
# Use -xdev to avoid crossing FS boundaries (but user may want full scan, adjust if necessary).
# We'll do full scan but ignore /proc /sys /dev to avoid errors.
find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -type f -perm /6000 -print 2>/dev/null | while read -r file; do
  # Get perms, owner:group
  perms=$(stat -c "%a" "$file" 2>/dev/null || echo "????")
  owner=$(stat -c "%U:%G" "$file" 2>/dev/null || echo "?:?")
  # Determine if setuid (u+s) or setgid (g+s) or both
  mode=$(stat -c "%A" "$file" 2>/dev/null || echo "---------")
  if echo "$mode" | grep -q 's'; then
    if echo "$mode" | awk '{print $3}' | grep -q 's'; then
      # fallback: simpler detection
      type="setuid/setgid"
    else
      # check specifically
      if echo "$mode" | cut -c4 | grep -q 's\|S'; then
        type="setuid"
      elif echo "$mode" | cut -c7 | grep -q 's\|S'; then
        type="setgid"
      else
        type="setuid/setgid"
      fi
    fi
  else
    # fallback using numerical check
    # if owner execute bit shows s in permission, use mapping from perms
    [ "$(( (perms / 1000) % 10 ))" -gt 0 ] 2>/dev/null && type="setuid/setgid" || type="setuid/setgid"
  fi

  # Try to find owning package (Debian/Ubuntu -> dpkg -S; RPM -> rpm -qf)
  pkg_info=""
  if command -v dpkg >/dev/null 2>&1; then
    pkg=$(dpkg -S "$file" 2>/dev/null | head -n1)
    if [ -n "$pkg" ]; then
      pkg_info=$(echo "$pkg" | sed 's/:.*//')
    else
      pkg_info="(no dpkg package)"
    fi
  elif command -v rpm >/dev/null 2>&1; then
    pkg=$(rpm -qf "$file" 2>/dev/null)
    if [ -n "$pkg" ]; then
      pkg_info="$pkg"
    else
      pkg_info="(no rpm package)"
    fi
  else
    pkg_info="(package manager unknown)"
  fi

  # Decide verdict: if not from a package, mark WARN. Also show WARN for unusual locations (e.g. /tmp)
  verdict="${GREEN}[OK]${RESET}"
  if echo "$pkg_info" | grep -qi "no .*package"; then
    verdict="${YELLOW}[WARN]${RESET}"
  fi
  if echo "$file" | grep -Eq '^/tmp|^/var/tmp|/home/'; then
    verdict="${YELLOW}[WARN]${RESET}"
  fi

  # Print row: include package info trimmed to 60 chars
  printf "%-8s | %-8s | %-15s | %-60s %b\n" "$type" "$perms" "$owner" "$file - ${pkg_info:0:55}" "$verdict"
done

# Summary and remediation tips
echo
echo "Summary and remediation:"
echo "  - Files with setuid/setgid should be rare and come from trusted packages."
echo "  - For each flagged file, investigate:"
echo "      stat -c '%A %a %U:%G %n' <file>"
echo "      ldd <file>             # check libraries used (if ELF)"
echo "      strings <file> | head  # quick inspection"
echo "      dpkg -S <file>         # on Debian/Ubuntu to find owning package"
echo "      rpm -qf <file>         # on RPM systems"
echo
echo "  - To remove setuid/setgid bits when not required:"
echo "      chmod u-s <file>   # remove setuid"
echo "      chmod g-s <file>   # remove setgid"
echo
echo "  - If a file is provided by a package but you still consider it risky, prefer:"
echo "      - replace it with a hardened alternative from distro repos, or"
echo "      - restrict access via filesystem ACLs or AppArmor/SELinux profiles rather than removing necessary bits blindly."
echo
echo "  - To generate a persistent remediation plan, consider creating an inventory and approving the minimal set of setuid/setgid executables needed by your environment."

ask_and_apply "R56 : Vérifier setuid/setgid ?" "find / -perm /6000 -ls 2>/dev/null | less"

# ---------------------------------------------------------------------------
# [R57] Check: Avoid executables with setuid/setgid owned by root
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R57] Check: setuid/setgid executables owned by root"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Header
printf "%-8s | %-8s | %-15s | %-60s\n" "Type" "Perms" "Owner:Group" "Path (package)"
printf "%-8s-+-%-8s-+-%-15s-+-%-60s\n" "--------" "--------" "---------------" "------------------------------------------------------------"

# Find root-owned files with setuid/setgid
find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o \
  -type f -perm /6000 -user root -print 2>/dev/null | while read -r file; do
  perms=$(stat -c "%a" "$file" 2>/dev/null || echo "????")
  owner=$(stat -c "%U:%G" "$file" 2>/dev/null || echo "?:?")
  mode=$(stat -c "%A" "$file" 2>/dev/null || echo "---------")

  # Type detection
  if echo "$mode" | grep -q 's'; then
    if echo "$mode" | cut -c4 | grep -q 's\|S'; then
      type="setuid-root"
    elif echo "$mode" | cut -c7 | grep -q 's\|S'; then
      type="setgid-root"
    else
      type="setuid/setgid-root"
    fi
  else
    type="setuid/setgid-root"
  fi

  # Try package info
  pkg_info=""
  if command -v dpkg >/dev/null 2>&1; then
    pkg=$(dpkg -S "$file" 2>/dev/null | head -n1)
    [ -n "$pkg" ] && pkg_info=$(echo "$pkg" | sed 's/:.*//') || pkg_info="(no dpkg package)"
  elif command -v rpm >/dev/null 2>&1; then
    pkg=$(rpm -qf "$file" 2>/dev/null)
    [ -n "$pkg" ] && pkg_info="$pkg" || pkg_info="(no rpm package)"
  else
    pkg_info="(package manager unknown)"
  fi

  verdict="${GREEN}[OK]${RESET}"
  if echo "$pkg_info" | grep -qi "no .*package"; then
    verdict="${YELLOW}[WARN]${RESET}"
  fi

  printf "%-8s | %-8s | %-15s | %-60s %b\n" "$type" "$perms" "$owner" "$file - ${pkg_info:0:55}" "$verdict"
done

echo
echo "Recommendations:"
echo "  - Keep setuid/setgid root executables to the strict minimum."
echo "  - Prefer sudo or su instead of relying on setuid-root binaries."
echo "  - To drop setuid/setgid bits:"
echo "      chmod u-s <file>   # remove setuid"
echo "      chmod g-s <file>   # remove setgid"
echo
echo "  - Review the necessity of each file: if only admins should run it, better to remove the bit and use sudo."
echo
echo "  - Generate a list of all root-owned setuid/setgid files with:"
echo "      find / -xdev -user root -type f -perm /6000 -ls"

ask_and_apply "R57 : Réduire setuid root ?" "chmod u-s /usr/bin/su"


# ---------------------------------------------------------------------------
# [R58] Check: Only install strictly necessary packages
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R58] Check: Minimal package installation"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Count total installed packages
if command -v dpkg >/dev/null 2>&1; then
  total_pkgs=$(dpkg -l | grep -c '^ii')
  echo -e "  Installed packages (dpkg): $total_pkgs"
elif command -v rpm >/dev/null 2>&1; then
  total_pkgs=$(rpm -qa | wc -l)
  echo -e "  Installed packages (rpm): $total_pkgs"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Unknown package manager (dpkg/rpm not found)"
  total_pkgs="?"
fi

# Look for packages typically unnecessary on a hardened server
echo
echo "Scanning for potentially unnecessary package categories..."
suspects="xserver-xorg gnome-shell kde-plasma desktop-base wayland x11-common games libreoffice thunderbird evolution"
found_any=0
for p in $suspects; do
  if command -v dpkg >/dev/null 2>&1; then
    if dpkg -l | grep -q "$p"; then
      echo -e "  ${YELLOW}[WARN]${RESET} Found $p installed (likely unnecessary on server)"
      found_any=1
    fi
  elif command -v rpm >/dev/null 2>&1; then
    if rpm -qa | grep -q "$p"; then
      echo -e "  ${YELLOW}[WARN]${RESET} Found $p installed (likely unnecessary on server)"
      found_any=1
    fi
  fi
done

if [ $found_any -eq 0 ]; then
  echo -e "  ${GREEN}[OK]${RESET} No obvious desktop/extra packages detected"
fi

echo
echo "Recommendations:"
echo "  - Use a minimal installation (no GUI on servers unless strictly required)."
echo "  - Avoid preconfigured 'roles' that pull many dependencies."
echo "  - Periodically review installed packages:"
echo "      dpkg -l | less"
echo "      rpm -qa | less"
echo "  - To remove unused packages:"
echo "      apt-get purge <pkg>   # Debian/Ubuntu"
echo "      dnf remove <pkg>      # Fedora/RHEL"
echo
echo "  - Consider using 'deborphan' (Debian/Ubuntu) or 'dnf repoquery --unneeded' (RHEL/Fedora)"
echo "    to find and remove orphaned packages."

ask_and_apply "R58 : Vérifier packages installés ?" "dpkg -l | less"


# ---------------------------------------------------------------------------
# [R59] Check: Use only trusted package repositories
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R59] Check: Trusted repositories only"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

if command -v apt >/dev/null 2>&1; then
  echo "Checking APT repositories (Debian/Ubuntu)..."
  apt_repos=$(grep -Ehv '^\s*#' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null | awk '{print $1, $2, $3, $4}')
  echo "$apt_repos" | while read -r repo; do
    if echo "$repo" | grep -qiE 'debian\.org|ubuntu\.com'; then
      echo -e "  ${GREEN}[OK]${RESET} Official repo: $repo"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} Non-official repo detected: $repo"
    fi
  done

elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  echo "Checking YUM/DNF repositories (RHEL/Fedora/CentOS)..."
  repo_cmd=$(command -v dnf || command -v yum)
  $repo_cmd repolist -v 2>/dev/null | grep -E 'Repo-id|Repo-name|Repo-baseurl' | while read -r line; do
    if echo "$line" | grep -qiE 'redhat\.com|centos\.org|fedora\.org'; then
      echo -e "  ${GREEN}[OK]${RESET} Official repo: $line"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} Non-official repo detected: $line"
    fi
  done

else
  echo -e "  ${YELLOW}[WARN]${RESET} Package manager not recognized (APT/YUM/DNF not found)."
fi

echo
echo "Recommendations:"
echo "  - Use only official distribution repositories or trusted internal mirrors."
echo "  - Avoid third-party or personal repositories unless strictly controlled and signed."
echo "  - Check repo GPG keys: apt-key list / rpm -qa gpg-pubkey*"
echo "  - Disable or remove untrusted repos from /etc/apt/sources.list.d/ or /etc/yum.repos.d/"

ask_and_apply "R59 : Vérifier dépôts non officiels ?" "cat /etc/apt/sources.list /etc/apt/sources.list.d/*"


# ---------------------------------------------------------------------------
# [R60] Check: Use hardened package repositories
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R60] Check: Prefer hardened repositories"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

if command -v apt >/dev/null 2>&1; then
  echo "Checking APT repositories for *-security and *-updates..."
  active_repos=$(grep -Ehv '^\s*#' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null)

  if echo "$active_repos" | grep -q "security"; then
    echo -e "  ${GREEN}[OK]${RESET} Security repo enabled"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} No security repo enabled"
  fi

  if echo "$active_repos" | grep -q "updates"; then
    echo -e "  ${GREEN}[OK]${RESET} Updates repo enabled"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} No updates repo enabled"
  fi

elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  echo "Checking YUM/DNF repositories for *-security..."
  repo_cmd=$(command -v dnf || command -v yum)
  $repo_cmd repolist enabled 2>/dev/null | grep -E "security|updates" | while read -r line; do
    echo -e "  ${GREEN}[OK]${RESET} Hardened repo detected: $line"
  done

  if ! $repo_cmd repolist enabled 2>/dev/null | grep -q "security"; then
    echo -e "  ${YELLOW}[WARN]${RESET} No security repository enabled"
  fi

else
  echo -e "  ${YELLOW}[WARN]${RESET} Package manager not recognized (APT/YUM/DNF not found)."
fi

echo
echo "Recommendations:"
echo "  - Always enable security repositories provided by your distribution."
echo "  - Prefer hardened builds (with extra compile-time protections, stricter defaults)."
echo "  - Between two available packages, choose the hardened version if offered (e.g., from 'security' repo)."
echo "  - Regularly check that security repos are active and prioritized:"
echo "      apt-cache policy <pkg>"
echo "      dnf updateinfo list security"

ask_and_apply "R60 : Vérifier dépôts sécurité/updates ?" "apt-cache policy"


# ---------------------------------------------------------------------------
# [R61] Check: Regular security updates
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R61] Check: Regular updates procedure"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

if command -v apt >/dev/null 2>&1; then
  echo "APT-based system detected (Debian/Ubuntu)."
  
  # Check last apt update timestamp
  if [ -f /var/lib/apt/periodic/update-success-stamp ]; then
    last_update=$(stat -c %y /var/lib/apt/periodic/update-success-stamp 2>/dev/null | cut -d'.' -f1)
    echo -e "  Last 'apt update': $last_update"
    days=$(( ( $(date +%s) - $(date -d "$last_update" +%s) ) / 86400 ))
    if [ $days -le 7 ]; then
      echo -e "  ${GREEN}[OK]${RESET} Updates checked within last $days days"
    else
      echo -e "  ${YELLOW}[WARN]${RESET} Updates not checked in the last $days days"
    fi
  else
    echo -e "  ${YELLOW}[WARN]${RESET} No record of recent 'apt update'"
  fi

  echo "  Run: apt update && apt upgrade -y"
  echo "  For security-only updates: unattended-upgrades package is recommended."

elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  pkg_mgr=$(command -v dnf || command -v yum)
  echo "YUM/DNF-based system detected (RHEL/CentOS/Fedora)."
  echo "  Checking for available updates..."
  $pkg_mgr check-update --security >/tmp/check_updates.$$ 2>/dev/null
  if [ -s /tmp/check_updates.$$ ]; then
    echo -e "  ${YELLOW}[WARN]${RESET} Security updates available:"
    head -n 20 /tmp/check_updates.$$
    echo "  ... (run: $pkg_mgr update --security)"
  else
    echo -e "  ${GREEN}[OK]${RESET} No pending security updates"
  fi
  rm -f /tmp/check_updates.$$

else
  echo -e "  ${YELLOW}[WARN]${RESET} Unknown package manager (APT/YUM/DNF not found)."
fi

echo
echo "Recommendations:"
echo "  - Define a regular update policy (weekly at least, daily for exposed systems)."
echo "  - Use unattended-upgrades (Debian/Ubuntu) or dnf-automatic/yum-cron (RHEL/Fedora)."
echo "  - Subscribe to CERT-FR security advisories (https://www.cert.ssi.gouv.fr/)."
echo "  - Monitor vendor security mailing lists / RSS feeds for installed software."

ask_and_apply "R61 : Mettre à jour ?" "apt update && apt upgrade -y"


# ---------------------------------------------------------------------------
# [R62] Check: Disable unnecessary services
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R62] Check: Running and enabled services"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

if command -v systemctl >/dev/null 2>&1; then
  echo "Systemd detected, listing services..."
  
  # List active services
  active_services=$(systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}')
  enabled_services=$(systemctl list-unit-files --type=service --state=enabled --no-pager --no-legend 2>/dev/null | awk '{print $1}')

  echo "  Active services:"
  echo "$active_services" | sed 's/^/    /'

  echo
  echo "  Enabled services:"
  echo "$enabled_services" | sed 's/^/    /'

  echo
  echo "Checking for commonly unnecessary services on servers..."
  suspects="avahi-daemon cups dbus rpcbind rpc.statd portmap hald ConsoleKit x11-common gdm lightdm"

  for s in $suspects; do
    if systemctl list-units --type=service --all | grep -q "$s"; then
      echo -e "  ${YELLOW}[WARN]${RESET} Service $s is installed"
      if systemctl is-active --quiet "$s" 2>/dev/null; then
        echo -e "      Status: running"
      fi
      if systemctl is-enabled --quiet "$s" 2>/dev/null; then
        echo -e "      Startup: enabled"
      fi
      echo "      => Consider disabling: systemctl disable --now $s"
    fi
  done

else
  echo -e "  ${YELLOW}[WARN]${RESET} systemctl not found. Cannot check services automatically."
  echo "  Use: service --status-all   (SysVinit systems)"
fi

echo
echo "Recommendations:"
echo "  - Keep only strictly required services."
echo "  - Disable unnecessary network-facing daemons: DHCP clients/servers, Avahi, RPC, CUPS, X11..."
echo "  - To disable: systemctl disable --now <service>"
echo "  - To remove completely: apt-get purge <pkg>   or   dnf remove <pkg>"

ask_and_apply "R62 : Désactiver services inutiles ?" "systemctl list-unit-files --type=service"


# ---------------------------------------------------------------------------
# [R63] Check: Disable non-essential service features & Linux capabilities
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R63] Check: Non-essential service features and Linux capabilities"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

echo "Reminder: Review service configs (SMTP, NTP, DNS) to disable unneeded features:"
echo "  - Postfix/Exim: disable open relay, unnecessary modules, TLS fallback where not required."
echo "  - ntpd/chronyd: restrict allowed peers, disable monitoring if unused."
echo "  - Bind/named: run in chroot, disable recursion unless required, minimal zone data."
echo

echo "Scanning for executables with Linux capabilities..."
if command -v getcap >/dev/null 2>&1; then
  tmpfile=$(mktemp)
  find / -xdev -type f -perm /111 -exec getcap {} \; 2>/dev/null >"$tmpfile"

  if [ -s "$tmpfile" ]; then
    echo -e "  ${YELLOW}[WARN]${RESET} Found executables with Linux capabilities:"
    cat "$tmpfile" | sed 's/^/    /' | head -n 50
    [ $(wc -l < "$tmpfile") -gt 50 ] && echo "    ... truncated (use getcap to review all)"
  else
    echo -e "  ${GREEN}[OK]${RESET} No executables with extra Linux capabilities found"
  fi
  rm -f "$tmpfile"
else
  echo -e "  ${YELLOW}[WARN]${RESET} getcap not installed (install libcap2-bin or equivalent to check)."
fi

echo
echo "Recommendations:"
echo "  - Remove unnecessary capabilities from executables:"
echo "      setcap -r <file>"
echo "  - Minimize service privileges using systemd directives (CapabilityBoundingSet, NoNewPrivileges)."
echo "  - Prefer running services as dedicated users with minimal rights."
echo "  - Review /etc/systemd/system/*.service for excessive privileges or open network exposure."

ask_and_apply "R63 : Vérifier fonctionnalités services (SMTP, NTP, DNS) ?" "echo ' Vérifier manuellement'"


# ---------------------------------------------------------------------------
# [R64] Check: Configure service privileges (least privilege principle)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R64] Check: Service privileges configuration"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

echo "Principle: Each service must run with the minimal privileges required."
echo "  - No service should run as root unless strictly necessary."
echo "  - Use dedicated service accounts instead of shared/system accounts."
echo "  - Drop unnecessary Linux capabilities."

# Vérifier les services systemd et leur utilisateur
echo
echo "Listing systemd services and their 'User=' directive (if set):"
systemctl show -p Id,User,Group --type=service 2>/dev/null | grep -E "Id=|User=|Group=" | sed 's/^/  /'

# Vérifier les exécutables avec capabilities
echo
echo "Scanning executables with Linux capabilities..."
if command -v getcap >/dev/null 2>&1; then
  tmpfile=$(mktemp)
  find / -xdev -type f -perm /111 -exec getcap {} \; 2>/dev/null >"$tmpfile"
  if [ -s "$tmpfile" ]; then
    echo -e "  ${YELLOW}[WARN]${RESET} Found executables with extra capabilities:"
    cat "$tmpfile" | sed 's/^/    /' | head -n 50
    [ $(wc -l < "$tmpfile") -gt 50 ] && echo "    ... truncated (use getcap to review all)"
  else
    echo -e "  ${GREEN}[OK]${RESET} No executables with extra capabilities found"
  fi
  rm -f "$tmpfile"
else
  echo -e "  ${YELLOW}[WARN]${RESET} getcap not installed (install libcap2-bin or equivalent)."
fi

# Recommandations
echo
echo "Recommendations for hardening services:"
echo "  - In unit files (/etc/systemd/system/*.service), configure:"
echo "      User=<dedicated_user>"
echo "      Group=<dedicated_group>"
echo "      CapabilityBoundingSet= (limit to required capabilities)"
echo "      NoNewPrivileges=yes"
echo "      PrivateTmp=yes"
echo "      ProtectSystem=strict"
echo "      ProtectHome=yes"
echo "  - Use 'setcap -r <file>' to remove unnecessary capabilities."
echo "  - Ensure no service uses 'root' unless strictly required."

ask_and_apply "R64 : Limiter privilèges services ?" "echo ' Modifier fichiers unit systemd manuellement'"


# ---------------------------------------------------------------------------
# [R65] Check & Harden: Service isolation (cloisonnement des services)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R65] Cloisonnement des services"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

echo "Principe : Chaque service doit être cloisonné afin de limiter l'impact"
echo "d'une compromission éventuelle (principe de minimisation)."
echo
echo "Techniques disponibles :"
echo "  - Namespaces, cgroups, seccomp (via systemd ou conteneurs)"
echo "  - Conteneurs (LXC, Docker, Podman)"
echo "  - Machines virtuelles (QEMU, KVM, Xen, VirtualBox)"
echo

# Vérifier si systemd-nspawn est disponible (conteneur léger)
if command -v systemd-nspawn >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} systemd-nspawn est disponible (conteneurs légers possibles)"
else
  echo -e "  ${YELLOW}[WARN]${RESET} systemd-nspawn absent : isolation via systemd limitée"
fi

# Vérifier si KVM est disponible
if lsmod | grep -q kvm; then
  echo -e "  ${GREEN}[OK]${RESET} Support KVM détecté (virtualisation noyau possible)"
else
  echo -e "  ${YELLOW}[WARN]${RESET} KVM non détecté : vérifier si la virtualisation est activée dans le BIOS/UEFI"
fi

# Vérifier si Docker ou Podman sont installés
if command -v docker >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} Docker installé (isolation via conteneurs possible)"
elif command -v podman >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} Podman installé (isolation rootless possible)"
else
  echo -e "  ${YELLOW}[WARN]${RESET} Aucun moteur de conteneur (Docker/Podman) installé"
fi

echo
echo "Recommandations d’isolation par service (systemd) :"
echo "  - Ajouter dans chaque unit file :"
echo "      PrivateTmp=yes          # espace /tmp isolé"
echo "      ProtectSystem=strict    # système de fichiers en lecture seule"
echo "      ProtectHome=yes         # pas d’accès aux /home"
echo "      NoNewPrivileges=yes     # empêche l’élévation de privilèges"
echo "      CapabilityBoundingSet=  # limiter les capabilities Linux"
echo "      RestrictSUIDSGID=yes    # empêche setuid/setgid"
echo "      RestrictNamespaces=yes  # bloque la création de namespaces"
echo "      SystemCallFilter=...    # filtrer les syscalls critiques"
echo
echo "  Exemple : /etc/systemd/system/nginx.service.d/hardening.conf"
echo "  -------------------------------------------"
echo "  [Service]"
echo "  PrivateTmp=yes"
echo "  ProtectSystem=strict"
echo "  ProtectHome=yes"
echo "  NoNewPrivileges=yes"
echo "  CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
echo "  RestrictSUIDSGID=yes"
echo "  RestrictNamespaces=yes"
echo "  SystemCallFilter=@system-service"
echo "  -------------------------------------------"
echo
echo "En complément, utiliser des environnements cloisonnés (conteneurs, VM, hyperviseurs)"
echo "pour les services critiques exposés sur le réseau."

ask_and_apply "R65 : Cloisonner services (PrivateTmp, ProtectSystem) ?" "echo '⚠️ Ajouter directives dans systemd unit files'"


# ---------------------------------------------------------------------------
# [R66] Check & Harden: Durcissement des composants de cloisonnement
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R66] Durcir les composants de cloisonnement"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

echo "Principe : Les mécanismes de cloisonnement (conteneurs, VM, hyperviseurs, PAM)"
echo "doivent être eux-mêmes durcis pour ne pas devenir un point faible."
echo

# Vérifier si AppArmor ou SELinux protège les conteneurs
if systemctl is-active apparmor >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} AppArmor actif : cloisonnement des conteneurs renforcé"
elif sestatus >/dev/null 2>&1; then
  if sestatus | grep -q "enforcing"; then
    echo -e "  ${GREEN}[OK]${RESET} SELinux enforcing : cloisonnement renforcé"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} SELinux installé mais pas en enforcing"
  fi
else
  echo -e "  ${YELLOW}[WARN]${RESET} Aucun LSM actif pour renforcer le cloisonnement"
fi

# Vérifier si Docker est configuré avec rootless mode
if command -v docker >/dev/null 2>&1; then
  if grep -q "rootless" <<< "$(docker info 2>/dev/null)"; then
    echo -e "  ${GREEN}[OK]${RESET} Docker rootless activé"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} Docker tourne probablement en root : activer rootless si possible"
  fi
fi

# Vérifier si Podman est installé (rootless par défaut)
if command -v podman >/dev/null 2>&1; then
  echo -e "  ${GREEN}[OK]${RESET} Podman installé (isolation rootless native)"
fi

# Vérifier KVM durci
if lsmod | grep -q kvm; then
  if grep -q "options kvm" /etc/modprobe.d/*.conf 2>/dev/null; then
    echo -e "  ${GREEN}[OK]${RESET} Options de durcissement KVM définies"
  else
    echo -e "  ${YELLOW}[WARN]${RESET} KVM actif mais sans options de durcissement explicites"
  fi
fi

echo
echo "Recommandations de durcissement :"
echo "  - Activer AppArmor ou SELinux pour contrôler les conteneurs et services"
echo "  - Pour Docker :"
echo "      -> utiliser --cap-drop=ALL et ne réactiver que les capabilities nécessaires"
echo "      -> activer le mode rootless"
echo "      -> utiliser des AppArmor/SELinux profiles"
echo "  - Pour systemd services : appliquer des directives de cloisonnement (PrivateTmp, ProtectSystem, etc.)"
echo "  - Pour KVM/VM : vérifier que le support IOMMU et la séparation mémoire sont activés"
echo "  - PAM :"
echo "      -> activer pam_mktemp ou pam_namespace pour isoler les répertoires temporaires"
echo "      -> désactiver tout module PAM non utilisé"
echo "      -> surveiller les logs PAM (/var/log/auth.log ou journalctl -u systemd-logind)"
echo
echo "Ces mesures garantissent que les composants de cloisonnement ne deviennent pas un vecteur d'attaque."

ask_and_apply "R66 : Durcir cloisonnement (AppArmor/SELinux/PAM) ?" "aa-status"


# ---------------------------------------------------------------------------
# [R67] Sécuriser les authentifications distantes par PAM
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R67] Sécuriser les authentifications distantes par PAM"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérification de la présence de modules PAM critiques
echo "[Check] Modules PAM disponibles :"
for mod in pam_krb5 pam_ldap pam_mysql pam_faillock pam_time pam_passwdqc pam_pwquality pam_wheel pam_mktemp pam_namespace; do
    if grep -q "$mod" /etc/pam.d/* 2>/dev/null; then
        echo -e "  ${GREEN}[OK]${RESET} $mod déjà utilisé"
    else
        echo -e "  ${YELLOW}[WARN]${RESET} $mod non configuré"
    fi
done

echo
echo "[Actions recommandées]"

# Exemple 1 : Sécuriser l’usage de su (réserver au groupe wheel uniquement)
if ! grep -q "pam_wheel.so" /etc/pam.d/su 2>/dev/null; then
    echo "Ajout de restriction su -> groupe wheel"
    echo "auth required pam_wheel.so use_uid root_only" >> /etc/pam.d/su
    echo "auth required pam_wheel.so use_uid root_only" >> /etc/pam.d/su-l
fi

# Exemple 2 : Politique de complexité des mots de passe (12+ caractères, 3 classes, pas de répétition)
if ! grep -q "pam_pwquality.so" /etc/pam.d/passwd 2>/dev/null; then
    echo "Configuration des règles de complexité pour les mots de passe"
    cat <<EOF >> /etc/pam.d/passwd
password required pam_pwquality.so minlen=12 minclass=3 \\
dcredit=0 ucredit=0 lcredit=0 ocredit=0 maxrepeat=1
EOF
fi

# Exemple 3 : Blocage temporaire des comptes après 3 échecs de connexion
for svc in login sshd; do
    if ! grep -q "pam_faillock.so" /etc/pam.d/$svc 2>/dev/null; then
        echo "Ajout de la protection faillock pour $svc"
        echo "auth required pam_faillock.so deny=3 unlock_time=300" >> /etc/pam.d/$svc
    fi
done

# Exemple 4 : Conseils de configuration LDAP/MySQL avec chiffrement
if grep -q "pam_ldap" /etc/pam.d/* 2>/dev/null; then
    echo -e "  ${YELLOW}[INFO]${RESET} PAM LDAP détecté : vérifier que /etc/ldap.conf force ldaps:// ou start_tls"
fi
if grep -q "pam_mysql" /etc/pam.d/* 2>/dev/null; then
    echo -e "  ${YELLOW}[INFO]${RESET} PAM MySQL détecté : vérifier que SSL/TLS est configuré dans /etc/pam_mysql.conf"
fi

echo
echo "Recommandations :"
echo "  - Utiliser Kerberos (pam_krb5) quand possible pour un chiffrement et anti-rejeu natif"
echo "  - Si LDAP : forcer ldaps:// ou start_tls dans /etc/ldap.conf"
echo "  - Si MySQL : activer SSL/TLS dans la configuration PAM MySQL"
echo "  - Ajouter pam_faillock pour limiter les tentatives bruteforce"
echo "  - Ajouter pam_time pour restreindre les plages horaires d’accès"
echo "  - Activer pam_mktemp ou pam_namespace pour des /tmp privés par utilisateur"
echo
echo "Les configurations PAM se trouvent sous /etc/pam.d/."
echo "Un test est recommandé après chaque modification avec :"
echo "  -> pamtester sshd <user> authenticate"

ask_and_apply "R67 : Sécuriser PAM distant (Kerberos/LDAP TLS) ?" "echo ' Vérifier /etc/pam.d/'"

# ---------------------------------------------------------------------------
# [R68] Protéger les mots de passe stockés avec un algorithme fort (yescrypt ou sha512crypt)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R68] Protection des mots de passe stockés"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérifier si yescrypt est supporté par PAM (Debian >= 11, Ubuntu >= 22.04…)
if grep -q "yescrypt" /etc/pam.d/common-password 2>/dev/null; then
    echo -e "${GREEN}[OK]${RESET} yescrypt déjà configuré dans /etc/pam.d/common-password"
else
    if grep -q "pam_unix.so" /etc/pam.d/common-password 2>/dev/null; then
        echo "[ACTION] Mise à jour de /etc/pam.d/common-password pour utiliser yescrypt"
        sed -i 's/^password.*pam_unix.so.*/password required pam_unix.so obscure yescrypt rounds=11/' /etc/pam.d/common-password
        echo -e "${GREEN}[OK]${RESET} Mot de passe configuré pour utiliser yescrypt (rounds=11)"
    else
        echo -e "${YELLOW}[WARN]${RESET} pam_unix.so non trouvé dans /etc/pam.d/common-password"
    fi
fi

# Vérifier fallback SHA512crypt si yescrypt non supporté
if ! grep -q "yescrypt" /etc/pam.d/common-password 2>/dev/null; then
    echo "[INFO] yescrypt non disponible -> fallback SHA512crypt"
    sed -i 's/^password.*pam_unix.so.*/password required pam_unix.so obscure sha512 rounds=65536/' /etc/pam.d/common-password
    echo -e "${GREEN}[OK]${RESET} Mot de passe configuré pour utiliser SHA512crypt (rounds=65536)"
fi

echo
echo "Vérifiez la configuration avec :"
echo "  grep pam_unix /etc/pam.d/common-password"
echo
echo "Recommandations :"
echo "  - Utiliser yescrypt si disponible (meilleure protection contre bruteforce CPU/GPU)"
echo "  - Sinon SHA-512crypt avec rounds élevés (>=65536)"
echo "  - Tester avec : mkpasswd -m yescrypt ou mkpasswd -m sha-512"

ask_and_apply "R68 : Protéger stockage mot de passe (yescrypt) ?" "echo 'password required pam_unix.so obscure yescrypt rounds=11' >> /etc/pam.d/common-password"


# ---------------------------------------------------------------------------
# [R69] Sécuriser les accès aux bases utilisateur distantes (NSS, LDAP, etc.)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R69] Sécurisation des accès aux bases utilisateur distantes"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérifier si NSS utilise une base distante (LDAP, NIS, etc.)
if grep -Eq "ldap|nis" /etc/nsswitch.conf 2>/dev/null; then
    echo -e "${YELLOW}[INFO]${RESET} NSS est configuré pour utiliser une base distante (LDAP/NIS détecté)."

    # Vérification de la configuration LDAP sécurisée
    if [ -f /etc/ldap/ldap.conf ]; then
        if grep -q "^TLS_CACERT" /etc/ldap/ldap.conf; then
            echo -e "${GREEN}[OK]${RESET} TLS activé pour LDAP (/etc/ldap/ldap.conf contient TLS_CACERT)."
        else
            echo -e "${YELLOW}[WARN]${RESET} LDAP sans TLS détecté. Ajout de la configuration sécurisée."
            cat <<EOF >> /etc/ldap/ldap.conf

# Sécurisation LDAP recommandée (ANSSI R69)
TLS_REQCERT demand
TLS_CACERT /etc/ssl/certs/ca-certificates.crt
EOF
            echo -e "${GREEN}[ACTION]${RESET} TLS activé pour LDAP avec vérification du certificat serveur."
        fi
    else
        echo -e "${YELLOW}[WARN]${RESET} /etc/ldap/ldap.conf non trouvé. Vérifiez manuellement si LDAP est sécurisé."
    fi

    # Vérification des credentials utilisés
    if [ -f /etc/libnss-ldap.conf ]; then
        if grep -q "root" /etc/libnss-ldap.conf; then
            echo -e "${YELLOW}[WARN]${RESET} Le compte utilisé pour LDAP semble être root. À corriger."
            echo "  -> Utilisez un compte de service dédié avec droits de lecture uniquement."
        else
            echo -e "${GREEN}[OK]${RESET} NSS utilise un compte non-root pour interroger la base distante."
        fi
    fi
else
    echo -e "${GREEN}[OK]${RESET} NSS n’utilise pas de base distante. Rien à sécuriser pour R69."
fi

ask_and_apply "R69 : Sécuriser NSS distant (TLS) ?" "echo 'Vérifier /etc/ldap.conf'"


# ---------------------------------------------------------------------------
# [R70] Séparer les comptes système et d'administrateur de l'annuaire
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R70] Vérification séparation comptes système et admin annuaire"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérification si NSS utilise LDAP
if grep -Eq "ldap" /etc/nsswitch.conf 2>/dev/null; then
    echo -e "${YELLOW}[INFO]${RESET} NSS utilise LDAP pour la résolution des comptes."

    # Vérification du compte configuré dans libnss-ldap ou sssd
    if [ -f /etc/libnss-ldap.conf ]; then
        BINDDN=$(grep -i "^binddn" /etc/libnss-ldap.conf | awk '{print $2}')
        if echo "$BINDDN" | grep -qi "admin"; then
            echo -e "${YELLOW}[WARN]${RESET} Le compte LDAP configuré est un administrateur ($BINDDN)."
            echo "  -> Remplacez-le par un compte de service dédié, en lecture seule."
        else
            echo -e "${GREEN}[OK]${RESET} Le compte LDAP utilisé n’est pas un administrateur : $BINDDN"
        fi
    elif [ -f /etc/sssd/sssd.conf ]; then
        BINDDN=$(grep -i "ldap_default_bind_dn" /etc/sssd/sssd.conf | awk -F= '{print $2}')
        if echo "$BINDDN" | grep -qi "admin"; then
            echo -e "${YELLOW}[WARN]${RESET} SSSD utilise un compte administrateur ($BINDDN)."
            echo "  -> Remplacez-le par un compte de service LDAP dédié et limité."
        else
            echo -e "${GREEN}[OK]${RESET} SSSD utilise un compte non-admin pour LDAP : $BINDDN"
        fi
    else
        echo -e "${YELLOW}[WARN]${RESET} Impossible de trouver une configuration LDAP (ni /etc/libnss-ldap.conf ni /etc/sssd/sssd.conf)."
    fi
else
    echo -e "${GREEN}[OK]${RESET} NSS n’utilise pas LDAP. Rien à vérifier pour R70."
fi

ask_and_apply "R70 : Séparer comptes système/admin annuaire ?" "echo 'Vérifier configuration LDAP/NSS'"


# ---------------------------------------------------------------------------
# [R71] Mise en place d’un système de journalisation sécurisé (rsyslog/syslog-ng)
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R71] Configuration du système de journalisation"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérifier si rsyslog est installé
if systemctl list-unit-files | grep -q rsyslog.service; then
    echo -e "${GREEN}[OK]${RESET} rsyslog est installé"

    # Vérification de l'activation du service
    if systemctl is-enabled rsyslog >/dev/null 2>&1; then
        echo -e "${GREEN}[OK]${RESET} rsyslog est activé au démarrage"
    else
        echo -e "${YELLOW}[WARN]${RESET} rsyslog est installé mais non activé"
        echo "[ACTION] Activation du service..."
        systemctl enable --now rsyslog
    fi

    # Vérifier si envoi vers un serveur distant
    if grep -qE "^\*\.\*.*@" /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null; then
        echo -e "${GREEN}[OK]${RESET} Journalisation distante configurée"
    else
        echo -e "${YELLOW}[WARN]${RESET} Aucune destination distante trouvée"
        echo "  -> Ajouter une ligne du type : *.* @@logserver.exemple.org:6514"
    fi

elif systemctl list-unit-files | grep -q syslog-ng.service; then
    echo -e "${GREEN}[OK]${RESET} syslog-ng est installé"

    if systemctl is-enabled syslog-ng >/dev/null 2>&1; then
        echo -e "${GREEN}[OK]${RESET} syslog-ng est activé au démarrage"
    else
        echo -e "${YELLOW}[WARN]${RESET} syslog-ng est installé mais non activé"
        echo "[ACTION] Activation du service..."
        systemctl enable --now syslog-ng
    fi

    # Vérifier si envoi vers serveur central
    if grep -q "destination logserver" /etc/syslog-ng/syslog-ng.conf 2>/dev/null; then
        echo -e "${GREEN}[OK]${RESET} Journalisation distante configurée dans syslog-ng"
    else
        echo -e "${YELLOW}[WARN]${RESET} Pas de serveur central configuré dans syslog-ng"
    fi
else
    echo -e "${YELLOW}[WARN]${RESET} Aucun démon syslog (rsyslog ou syslog-ng) installé."
    echo "  -> Installer rsyslog (par défaut sur Debian) : apt install rsyslog"
fi

# Vérification des droits d'accès aux journaux
LOGDIR="/var/log"
if [ -d "$LOGDIR" ]; then
    BAD_PERMS=$(find "$LOGDIR" -type f -perm -o+r -exec ls -l {} \;)
    if [ -n "$BAD_PERMS" ]; then
        echo -e "${YELLOW}[WARN]${RESET} Certains journaux sont lisibles par tout le monde"
        echo "$BAD_PERMS"
        echo "  -> Restreindre avec : chmod o-r <fichier>"
    else
        echo -e "${GREEN}[OK]${RESET} Les journaux ont des permissions restrictives"
    fi
fi

ask_and_apply "R71 : Installer rsyslog ?" "apt install -y rsyslog"


# ---------------------------------------------------------------------------
# [R72] Mise en place de journaux d’activité de service dédiés
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R72] Vérification et configuration des journaux d’activité par service"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérification de rsyslog (cas Debian/Ubuntu)
if systemctl list-unit-files | grep -q rsyslog.service; then
    echo -e "${GREEN}[OK]${RESET} rsyslog est installé"

    # Exemple : règles de séparation pour ssh et apache
    RSYSLOG_DIR="/etc/rsyslog.d"
    SSH_LOG="$RSYSLOG_DIR/10-ssh.conf"
    APACHE_LOG="$RSYSLOG_DIR/10-apache.conf"

    if [ ! -f "$SSH_LOG" ]; then
        cat <<EOF > "$SSH_LOG"
# Journal dédié SSH
:programname, isequal, "sshd" /var/log/ssh.log
& stop
EOF
        touch /var/log/ssh.log
        chmod 0600 /var/log/ssh.log
        chown syslog:adm /var/log/ssh.log
        echo -e "${GREEN}[ACTION]${RESET} Journal dédié configuré pour SSH (/var/log/ssh.log)"
    else
        echo -e "${GREEN}[OK]${RESET} Journal dédié SSH déjà configuré"
    fi

    if [ ! -f "$APACHE_LOG" ]; then
        cat <<EOF > "$APACHE_LOG"
# Journal dédié Apache
:programname, isequal, "apache2" /var/log/apache2.log
& stop
EOF
        touch /var/log/apache2.log
        chmod 0600 /var/log/apache2.log
        chown syslog:adm /var/log/apache2.log
        echo -e "${GREEN}[ACTION]${RESET} Journal dédié configuré pour Apache (/var/log/apache2.log)"
    else
        echo -e "${GREEN}[OK]${RESET} Journal dédié Apache déjà configuré"
    fi

    systemctl restart rsyslog
else
    echo -e "${YELLOW}[WARN]${RESET} rsyslog non trouvé. Vérifiez si syslog-ng est utilisé."
fi

# Vérification auditd
if systemctl list-unit-files | grep -q auditd.service; then
    echo -e "${GREEN}[OK]${RESET} auditd est installé"

    if systemctl is-enabled auditd >/dev/null 2>&1; then
        echo -e "${GREEN}[OK]${RESET} auditd activé"
    else
        echo -e "${YELLOW}[WARN]${RESET} auditd non activé. Activation en cours..."
        systemctl enable --now auditd
    fi
else
    echo -e "${YELLOW}[WARN]${RESET} auditd n’est pas installé"
    echo "  -> Installer avec : apt install auditd audispd-plugins"
fi

ask_and_apply "R72 : Configurer journaux dédiés ?" "echo '*.* /var/log/all.log' >> /etc/rsyslog.conf && systemctl restart rsyslog"


# ---------------------------------------------------------------------------
# [R73] Journalisation de l’activité système avec auditd
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R73] Configuration de auditd pour journaliser l’activité système"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérification si auditd est installé
if ! command -v auditctl >/dev/null 2>&1; then
    echo -e "${YELLOW}[WARN]${RESET} auditd n’est pas installé"
    echo "  -> Installation : apt install auditd audispd-plugins"
else
    echo -e "${GREEN}[OK]${RESET} auditd est présent"
fi

RULES_FILE="/etc/audit/rules.d/hardening.rules"

# Création d’un fichier de règles recommandé par l’ANSSI
cat <<'EOF' > "$RULES_FILE"
# -------------------------------
# Règles auditd – ANSSI R73
# -------------------------------

# Exécution de insmod, rmmod et modprobe
-w /sbin/insmod -p x
-w /sbin/modprobe -p x
-w /sbin/rmmod -p x
-w /bin/kmod -p x

# Journaliser les modifications dans /etc/
-w /etc/ -p wa

# Surveillance des opérations de montage/démontage
-a exit,always -S mount -S umount2

# Appels de syscalls suspects x86
-a exit,always -S ioperm -S modify_ldt

# Appels de syscalls rares et critiques
-a exit,always -S get_kernel_syms -S ptrace
-a exit,always -S prctl

# Surveillance des créations/suppressions de fichiers (impact performance possible)
-a exit,always -F arch=b64 -S unlink -S rmdir -S rename
-a exit,always -F arch=b64 -S creat -S open -S openat -F exit=-EACCES
-a exit,always -F arch=b64 -S truncate -S ftruncate -F exit=-EACCES

# Surveillance du chargement/changement/déchargement de modules noyau
-a exit,always -F arch=b64 -S init_module -S delete_module
-a exit,always -F arch=b64 -S finit_module

# Verrouillage de la configuration auditd
-e 2
EOF

chmod 0640 "$RULES_FILE"
chown root:root "$RULES_FILE"

echo -e "${GREEN}[OK]${RESET} Règles ANSSI appliquées dans $RULES_FILE"

# Rechargement des règles
if systemctl is-active auditd >/dev/null 2>&1; then
    augenrules --load >/dev/null 2>&1
    systemctl restart auditd
    echo -e "${GREEN}[OK]${RESET} auditd rechargé avec les nouvelles règles"
else
    echo -e "${YELLOW}[WARN]${RESET} auditd n’est pas actif. Activez avec : systemctl enable --now auditd"
fi

ask_and_apply "R73 : Installer auditd ?" "apt install -y auditd audispd-plugins && systemctl enable --now auditd"


# ---------------------------------------------------------------------------
# [R74] Durcissement du service de messagerie locale
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R74] Configuration du service de messagerie locale (Postfix/Sendmail/Exim)"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Vérification si Postfix est installé (cas le plus fréquent)
if command -v postconf >/dev/null 2>&1; then
    echo -e "${GREEN}[OK]${RESET} Postfix est installé"

    # Restreindre à l'interface loopback uniquement
    postconf -e "inet_interfaces = loopback-only"
    postconf -e "inet_protocols = ipv4"

    # Interdire le relai sauf pour localhost
    postconf -e "mynetworks = 127.0.0.0/8 [::1]/128"
    postconf -e "relay_domains ="

    # Sauvegarde du fichier d’alias avant modification
    cp /etc/aliases /etc/aliases.bak.$(date +%F-%H%M)

    # Ajout d’un alias root → admin
    if ! grep -q "^root:" /etc/aliases; then
        echo "root: admin" >> /etc/aliases
        echo -e "${GREEN}[OK]${RESET} Alias root → admin ajouté dans /etc/aliases"
    else
        echo -e "${YELLOW}[WARN]${RESET} Un alias root existe déjà dans /etc/aliases"
    fi

    # Mise à jour de la base des alias
    newaliases >/dev/null 2>&1

    systemctl restart postfix
    echo -e "${GREEN}[OK]${RESET} Postfix redémarré avec la configuration durcie"

else
    echo -e "${YELLOW}[WARN]${RESET} Postfix n’est pas installé."
    echo "  -> Vérifiez si Sendmail ou Exim est utilisé et appliquez une restriction similaire :"
    echo "     - Écoute uniquement sur 127.0.0.1"
    echo "     - Refus des connexions distantes"
    echo "     - Alias root redirigé vers un compte valide"
fi

ask_and_apply "R74 : Restreindre mail local (Postfix/Exim → 127.0.0.1) ?" "echo 'inet_interfaces = loopback-only' >> /etc/postfix/main.cf && systemctl restart postfix"


# ---------------------------------------------------------------------------
# [R75] Configuration des alias de messagerie pour les comptes de service
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R75] Mise en place des alias de messagerie des comptes de service"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

ALIASES_FILE="/etc/aliases"
BACKUP_FILE="/etc/aliases.bak.$(date +%F-%H%M)"
ADMIN_MAIL="admin"

# Sauvegarde du fichier d’alias avant modification
cp "$ALIASES_FILE" "$BACKUP_FILE"
echo -e "${GREEN}[OK]${RESET} Sauvegarde de $ALIASES_FILE → $BACKUP_FILE"

# Comptes de service typiques à rediriger
SERVICE_ACCOUNTS=("root" "daemon" "bin" "sys" "sync" "games" "man" "lp" "mail" "news" "uucp" "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody")

for account in "${SERVICE_ACCOUNTS[@]}"; do
    if grep -q "^$account:" "$ALIASES_FILE"; then
        echo -e "${YELLOW}[WARN]${RESET} Un alias existe déjà pour $account, non modifié."
    else
        echo "$account: $ADMIN_MAIL" >> "$ALIASES_FILE"
        echo -e "${GREEN}[OK]${RESET} Alias ajouté : $account → $ADMIN_MAIL"
    fi
done

# Mise à jour de la base des alias
newaliases >/dev/null 2>&1
echo -e "${GREEN}[OK]${RESET} Base des alias mise à jour"

ask_and_apply "R75 : Configurer alias root/daemon vers admin ?" "echo 'root: admin' >> /etc/aliases && newaliases"


# ---------------------------------------------------------------------------
# [R76] Sceller et vérifier l'intégrité des fichiers système
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R76] Mise en place du scellement et de la vérification d'intégrité"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Exemple basé sur AIDE (Advanced Intrusion Detection Environment)
PKG_MANAGER=$(command -v apt || command -v dnf || command -v yum || command -v zypper)

# Installation d'AIDE si absent
if ! command -v aide >/dev/null 2>&1; then
    if [ -n "$PKG_MANAGER" ]; then
        echo -e "${YELLOW}[INFO]${RESET} Installation d'AIDE..."
        if [[ "$PKG_MANAGER" =~ apt$ ]]; then
            apt update && apt install -y aide
        else
            $PKG_MANAGER install -y aide
        fi
    else
        echo -e "${YELLOW}[WARN]${RESET} Impossible de détecter le gestionnaire de paquets."
    fi
fi

# Initialisation de la base d’intégrité
if [ ! -f /var/lib/aide/aide.db.gz ]; then
    aideinit
    echo -e "${GREEN}[OK]${RESET} Base AIDE initialisée."
else
    echo -e "${YELLOW}[INFO]${RESET} Base AIDE déjà présente."
fi

# Vérification programmée (exemple : cron.daily)
CRON_FILE="/etc/cron.daily/aide-check"
if [ ! -f "$CRON_FILE" ]; then
    cat > "$CRON_FILE" <<'EOF'
#!/bin/bash
LOGFILE="/var/log/aide-check.log"
DATE=$(date +"%F %T")
echo "[$DATE] Vérification AIDE lancée" >> "$LOGFILE"
/usr/bin/aide.wrapper --check >> "$LOGFILE" 2>&1
EOF
    chmod +x "$CRON_FILE"
    echo -e "${GREEN}[OK]${RESET} Vérification quotidienne programmée dans $CRON_FILE"
else
    echo -e "${YELLOW}[INFO]${RESET} Vérification AIDE déjà programmée."
fi

echo -e "${GREEN}[OK]${RESET} Scellement et contrôle d'intégrité configurés."

ask_and_apply "R76 : Init base AIDE ?" "aideinit"


# ---------------------------------------------------------------------------
# [R77] Protection de la base de données des scellés
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R77] Mise en place de la protection cryptographique de la base AIDE"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

AIDE_DB="/var/lib/aide/aide.db.gz"
SIGNED_DB="/var/lib/aide/aide.db.gz.sig"
PUB_KEY="/etc/aide/public_key.pem"
PRIV_KEY="/root/.keys/aide_private_key.pem"

# Génération d'une paire de clés si non existante
if [ ! -f "$PRIV_KEY" ] || [ ! -f "$PUB_KEY" ]; then
    echo -e "${YELLOW}[INFO]${RESET} Génération d'une paire de clés RSA pour la signature."
    mkdir -p /root/.keys
    chmod 700 /root/.keys
    openssl genrsa -out "$PRIV_KEY" 4096
    openssl rsa -in "$PRIV_KEY" -pubout -out "$PUB_KEY"
    chmod 600 "$PRIV_KEY"
    chmod 644 "$PUB_KEY"
fi

# Signature de la base AIDE
if [ -f "$AIDE_DB" ]; then
    openssl dgst -sha512 -sign "$PRIV_KEY" -out "$SIGNED_DB" "$AIDE_DB"
    echo -e "${GREEN}[OK]${RESET} Base de scellement signée : $SIGNED_DB"
else
    echo -e "${YELLOW}[WARN]${RESET} Base AIDE introuvable. Lancer aideinit avant."
fi

# Exemple de vérification d’intégrité
if [ -f "$SIGNED_DB" ]; then
    openssl dgst -sha512 -verify "$PUB_KEY" -signature "$SIGNED_DB" "$AIDE_DB" \
        && echo -e "${GREEN}[OK]${RESET} Signature valide." \
        || echo -e "${YELLOW}[ALERTE]${RESET} Signature invalide !"
fi

echo -e "${GREEN}[OK]${RESET} Protection cryptographique de la base AIDE en place."

ask_and_apply "R77 : Protéger base AIDE ?" "gpg --sign /var/lib/aide/aide.db"


# ---------------------------------------------------------------------------
# [R78] Cloisonnement des services réseau
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R78] Vérification et recommandations pour l’hébergement des services réseau"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# Liste des services écoutant sur le réseau
ss -tulpen | grep LISTEN || echo -e "${YELLOW}[INFO]${RESET} Aucun service en écoute réseau détecté."

echo -e "${YELLOW}[INFO]${RESET} Chaque service réseau doit idéalement être isolé :"
echo -e "  - ${GREEN}Compte système dédié${RESET} (ex : nginx, mysql, postfix…)"
echo -e "  - ${GREEN}Conteneur dédié${RESET} (Docker, Podman, LXC…)"
echo -e "  - ${GREEN}Machine virtuelle dédiée${RESET} (KVM, Xen, VirtualBox…)"
echo -e "  - ${GREEN}Serveur physique distinct${RESET} pour services critiques"

# Exemple : créer un utilisateur système dédié à un service
SERVICE="monservice"
if ! id "$SERVICE" &>/dev/null; then
    useradd --system --shell /usr/sbin/nologin --home-dir /var/lib/$SERVICE $SERVICE
    echo -e "${GREEN}[OK]${RESET} Compte système créé pour le service : $SERVICE"
else
    echo -e "${YELLOW}[INFO]${RESET} Compte système déjà existant pour $SERVICE"
fi

# Vérification rapide que les services n’utilisent pas root
ROOT_SERVICES=$(ss -tulpen | awk '{print $6}' | grep -w "uid:0" | wc -l)
if [ "$ROOT_SERVICES" -gt 0 ]; then
    echo -e "${YELLOW}[ALERTE]${RESET} $ROOT_SERVICES service(s) réseau tournent en root. Revoir leur configuration."
else
    echo -e "${GREEN}[OK]${RESET} Aucun service réseau ne tourne directement en root."
fi

ask_and_apply "R78 : Cloisonner services réseau (Docker/VM/containeurs) ?" "echo ' Vérifier selon infra'"


# ---------------------------------------------------------------------------
# [R79] Durcissement et surveillance des services exposés
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R79] Vérification et recommandations pour les services exposés"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# 1. Lister les services en écoute réseau
echo -e "${YELLOW}[INFO]${RESET} Services actuellement en écoute :"
ss -tulpen | grep LISTEN || echo -e "${YELLOW}[INFO]${RESET} Aucun service en écoute détecté."

# 2. Vérifier si des services écoutent sur 0.0.0.0 (toutes interfaces)
OPEN_SERVICES=$(ss -tulpen | grep -E '0\.0\.0\.0|::' | wc -l)
if [ "$OPEN_SERVICES" -gt 0 ]; then
    echo -e "${YELLOW}[ALERTE]${RESET} $OPEN_SERVICES service(s) exposé(s) sur toutes les interfaces (0.0.0.0 ou ::)."
    echo "=> Limitez l'écoute aux seules IP nécessaires (ex: 127.0.0.1 ou IP interne)."
else
    echo -e "${GREEN}[OK]${RESET} Aucun service n’écoute sur toutes les interfaces réseau."
fi

# 3. Vérifier si certains services tournent en root
ROOT_SERVICES=$(ss -tulpen | awk '{print $6}' | grep -w "uid:0" | wc -l)
if [ "$ROOT_SERVICES" -gt 0 ]; then
    echo -e "${YELLOW}[ALERTE]${RESET} $ROOT_SERVICES service(s) exposé(s) tournent en root."
    echo "=> Revoir leur configuration et privilégier un compte système dédié."
else
    echo -e "${GREEN}[OK]${RESET} Aucun service exposé ne tourne directement en root."
fi

# 4. Rappel des mesures de durcissement
echo -e "${YELLOW}[INFO]${RESET} Mesures de durcissement recommandées :"
echo "  - Appliquer les mises à jour de sécurité régulièrement."
echo "  - Limiter l’exposition réseau (bind uniquement sur les IP nécessaires)."
echo "  - Désactiver ou supprimer les modules/plugins inutiles."
echo "  - Utiliser TLS fort (versions récentes, suites de chiffrement robustes)."
echo "  - Activer la journalisation dédiée et surveiller les anomalies."
echo "  - Utiliser un WAF ou équivalent pour les services web sensibles."
echo "  - Mettre en place un IDS/IPS (fail2ban, Suricata, Wazuh…) selon le contexte."

ask_and_apply "R79 : Surveiller services exposés (IDS/IPS, journaux) ?" "echo 'Ajouter fail2ban/suricata'"


# ---------------------------------------------------------------------------
# [R80] Réduire la surface d'attaque des services réseau
# ---------------------------------------------------------------------------
echo "------------------------------------------"
echo "[R80] Vérification des services réseau en écoute"

GREEN="${GREEN:-\e[32m}"
YELLOW="${YELLOW:-\e[33m}"
RESET="${RESET:-\e[0m}"

# 1. Lister les services en écoute (méthode portable)
echo -e "${YELLOW}[INFO]${RESET} Services réseau en écoute (TCP/UDP) :"
ss -tulpen || netstat -tulpen

# 2. Vérifier si des services écoutent sur toutes les interfaces (0.0.0.0 ou ::)
OPEN_SERVICES=$(ss -tulpen | grep -E '0\.0\.0\.0|::' | wc -l)
if [ "$OPEN_SERVICES" -gt 0 ]; then
    echo -e "${YELLOW}[ALERTE]${RESET} $OPEN_SERVICES service(s) écoutent sur toutes les interfaces."
    echo "=> Reconfigurez pour qu’ils n’écoutent que sur l’IP locale ou l’IP interne nécessaire."
else
    echo -e "${GREEN}[OK]${RESET} Aucun service n’écoute sur toutes les interfaces."
fi

# 3. Vérifier si SSH est limité à une interface spécifique
if grep -q "^ListenAddress" /etc/ssh/sshd_config; then
    echo -e "${GREEN}[OK]${RESET} SSH est configuré avec ListenAddress dans sshd_config."
else
    echo -e "${YELLOW}[ALERTE]${RESET} SSH écoute probablement sur toutes les interfaces (0.0.0.0)."
    echo "=> Ajoutez 'ListenAddress <IP>' dans /etc/ssh/sshd_config."
fi

# 4. Recommandations générales
echo -e "${YELLOW}[INFO]${RESET} Mesures de réduction de surface d’attaque :"
echo "  - Restreindre l’écoute réseau à 127.0.0.1 pour les services internes."
echo "  - Restreindre à l’IP LAN pour les services internes à l’organisation."
echo "  - Éviter 0.0.0.0 (toutes interfaces) sauf nécessité absolue."
echo "  - Appliquer un filtrage firewall (iptables/nftables/pfSense)."
echo "  - Utiliser tcpwrappers ou systemd socket binding si disponibles."

ask_and_apply "R80 : Restreindre écoute services réseau ?" "sed -i 's/#ListenAddress 0.0.0.0/ListenAddress 127.0.0.1/' /etc/ssh/sshd_config && systemctl restart ssh"

echo ""
echo "=== Fin du script ANSSI interactif ==="
