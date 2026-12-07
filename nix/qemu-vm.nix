# Nix environment for running PQCARD integration tests against a pinned
# ESP32-S2 QEMU build and a disposable Linux KVM USB/IP test VM.
{ pkgs, pqcardPkg }:
let
  kernel = pkgs.linuxPackages.kernel;
  kmods = kernel.modules;
  kver = kernel.modDirVersion;

  qemuBuildDeps = with pkgs; [
    bash
    cacert
    pkg-config
    gcc
    gnumake
    ninja
    meson
    cmake
    python3
    glib
    glib.dev
    pixman
    zlib
    zstd
    libslirp
    libaio
    ncurses
    bzip2
    libgcrypt
    libcap_ng
    gettext
    flex
    bison
    perl
    which
    dtc
    spice-protocol
    python3Packages.tomli
    python3Packages.requests
    git
  ];

  vmInitrd = pkgs.runCommand "pqcard-usbip-vm-initrd" {
    nativeBuildInputs = [ pkgs.cpio pkgs.gzip pkgs.xz ];
  } ''
    mkdir -p root/bin root/sbin root/proc root/sys root/dev root/run root/tmp \
             root/etc root/root root/nix/store root/work root/lib/modules
    printf 'root:x:0:0:root:/root:/bin/sh\n' > root/etc/passwd
    printf 'root:x:0:\n' > root/etc/group
    cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
    chmod 755 root/bin/busybox
    for cmd in sh mount mkdir ls cat echo printf sleep ip ifconfig route insmod poweroff \
               nc grep awk sed head tail tr cut sort wc cp mv rm chmod dmesg uname \
               ln seq readlink basename dirname kill ps mktemp find test true false setsid; do
      ln -s busybox "root/bin/$cmd"
    done

    for mod in \
      kernel/drivers/virtio/virtio_ring.ko.xz \
      kernel/drivers/virtio/virtio.ko.xz \
      kernel/drivers/virtio/virtio_pci_legacy_dev.ko.xz \
      kernel/drivers/virtio/virtio_pci_modern_dev.ko.xz \
      kernel/drivers/virtio/virtio_pci.ko.xz \
      kernel/drivers/net/net_failover.ko.xz \
      kernel/net/core/failover.ko.xz \
      kernel/drivers/net/virtio_net.ko.xz \
      kernel/fs/netfs/netfs.ko.xz \
      kernel/net/9p/9pnet.ko.xz \
      kernel/net/9p/9pnet_virtio.ko.xz \
      kernel/fs/9p/9p.ko.xz \
      kernel/drivers/usb/usbip/usbip-core.ko.xz \
      kernel/drivers/usb/usbip/vhci-hcd.ko.xz \
      kernel/drivers/usb/class/cdc-acm.ko.xz; do
      src="${kmods}/lib/modules/${kver}/$mod"
      base="$(basename "$mod" .xz)"
      xz -dc "$src" > "root/lib/modules/$base"
    done

    cat > root/init <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mkdir -p /run/pcscd /dev/pts /var/run
ln -sf /run/pcscd /var/run/pcscd

for m in virtio_ring.ko virtio.ko virtio_pci_legacy_dev.ko virtio_pci_modern_dev.ko virtio_pci.ko \
         failover.ko net_failover.ko virtio_net.ko \
         netfs.ko 9pnet.ko 9pnet_virtio.ko 9p.ko \
         usbip-core.ko vhci-hcd.ko cdc-acm.ko; do
  insmod "/lib/modules/$m" || echo "WARN: insmod $m failed"
done

ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2

mount -t 9p -o trans=virtio,version=9p2000.L,ro nix-store /nix/store
mount -t 9p -o trans=virtio,version=9p2000.L,rw work /work

RC=0
if [ -x /work/guest-test.sh ]; then
  /work/guest-test.sh
  RC=$?
else
  echo "ERROR: /work/guest-test.sh not found"
  RC=1
fi
echo "$RC" > /work/guest-exit-code
echo "VM_GUEST_EXIT=$RC"
poweroff -f
EOF
    chmod +x root/init
    (cd root && find . | cpio -H newc -o | gzip -1 > "$out")
  '';

  vmTools = with pkgs; [
    qemu_kvm
    linuxPackages.usbip
    pcsclite
    ccid
    esptool
    usbutils
    openssh
    coreutils
  ];
  qemuLibDeps = with pkgs; [
    glib
    pixman
    zlib
    zstd
    libslirp
    libaio
    ncurses
    bzip2
    libgcrypt
    libcap_ng
    spice-protocol
  ];
  qemuIncludePath = pkgs.lib.makeSearchPathOutput "dev" "include" qemuLibDeps;
  qemuLibraryPath = pkgs.lib.makeSearchPathOutput "lib" "lib" qemuLibDeps;
  qemuPkgConfigPath =
    "${pkgs.lib.makeSearchPathOutput "dev" "lib/pkgconfig" qemuLibDeps}:${pkgs.lib.makeSearchPathOutput "dev" "share/pkgconfig" qemuLibDeps}";
in
{
  inherit qemuBuildDeps qemuIncludePath qemuLibraryPath qemuPkgConfigPath vmInitrd vmTools;
  vmKernel = "${kernel}/bzImage";
  vmQemuX86 = "${pkgs.qemu_kvm}/bin/qemu-system-x86_64";
  vmPathExtra = "${pqcardPkg}/bin:${pkgs.linuxPackages.usbip}/bin:${pkgs.pcsclite}/bin:${pkgs.esptool}/bin:${pkgs.openssl}/bin:${pkgs.age}/bin:${pkgs.usbutils}/bin:${pkgs.openssh}/bin:${pkgs.bash}/bin:${pkgs.coreutils}/bin:${pkgs.python3.withPackages (ps: [ ps.pyscard ])}/bin";
  vmCcidDrivers = "${pkgs.ccid}/pcsc/drivers";
}
