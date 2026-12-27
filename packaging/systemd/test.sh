#!/usr/bin/env bash
# Follows docs/linux.md in a new virtual machine that has a TPM2, and then
# docs/from-nothing.md in another that has none, with only a backup and one
# recovery key of the first. `make test/systemd` runs this. packaging/systemd/
# guest.sh is the part that runs inside.
set -euo pipefail
cd "$(dirname "$0")/../.."

case $(uname -m) in
arm64 | aarch64) readonly arch=arm64 machine=aarch64 ;;
*) readonly arch=amd64 machine=x86_64 ;;
esac
for tool in "qemu-system-$machine" qemu-img curl ssh python3 openssl; do
	command -v "$tool" >/dev/null || { echo "$tool is not installed. Install it (on Debian: qemu-system, qemu-utils, ovmf, swtpm), then run \`make test/systemd\` again."; exit 1; }
done
tpm=yes
if ! command -v swtpm >/dev/null; then
	if [[ -n ${CI:-} ]]; then
		echo "swtpm is not installed, so nothing would test the TPM2. Install it."
		exit 1
	fi
	echo "swtpm is not installed, so this run does not test the TPM2."
	tpm=no
fi

readonly work=$PWD/build/systemd cache=$PWD/build/images
rm -rf "$work"
mkdir -p "$work/share" "$cache"
sockets=$(mktemp -d) # a socket's path has to be short
readonly sockets
clean_up() {
	local code=$? pids
	pids=$(jobs -p)
	# shellcheck disable=SC2086 # one word for each process
	[[ -z $pids ]] || kill $pids 2>/dev/null || true
	if [[ $code != 0 ]]; then
		for log in "$work"/*.console; do echo "== $log"; tail -20 "$log"; done
	fi
	rm -rf "$sockets"
	exit "$code"
}
trap clean_up EXIT

echo "== Get the image of Debian 13"
readonly image=debian-13-genericcloud-$arch.qcow2 from=https://cloud.debian.org/images/cloud/trixie/latest
curl --fail --silent --show-error --location "$from/SHA512SUMS" | grep " $image\$" >"$work/SHA512SUMS"
checked() {
	local sum
	sum=$(openssl dgst -sha512 -r "$cache/$image" 2>/dev/null | cut -d' ' -f1)
	[[ -n $sum && $(<"$work/SHA512SUMS") == "$sum "* ]]
}
checked || curl --fail --silent --show-error --location --output "$cache/$image" "$from/$image"
checked || { echo "The image does not have the checksum that Debian published."; exit 1; }

echo "== Make what a release has, and a certificate"
"${MAKE:-make}" --silent release/files RELEASE_TARGETS="linux/$arch" RELEASE_DIR="$work/share/release"
cp -R docs packaging/systemd/guest.sh "$work/share/"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=fob.example.com \
	-addext "subjectAltName=DNS:fob.example.com" -keyout "$work/share/tls.key" -out "$work/share/tls.crt" 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$work/ssh"
printf 'instance-id: fob\n' >"$work/share/meta-data"
cat >"$work/share/user-data" <<YAML
#cloud-config
disable_root: false
users: [{name: root, ssh_authorized_keys: ["$(<"$work/ssh.pub")"]}]
YAML
# The machines read their settings from here, at the address they see the host at.
python3 -m http.server --bind 127.0.0.1 --directory "$work/share" 15080 >"$work/http.log" 2>&1 &

boot() { # NAME SSH_PORT TPM
	local name=$1 port=$2 options=()
	qemu-img create -q -f qcow2 -b "$cache/$image" -F qcow2 "$work/$name.qcow2" 8G
	if [[ $arch == arm64 ]]; then
		local firmware=/usr/share/qemu-efi-aarch64/QEMU_EFI.fd
		[[ -e $firmware ]] || firmware=$(dirname "$(command -v "qemu-system-$machine")")/../share/qemu/edk2-aarch64-code.fd
		options+=(-machine virt -bios "$firmware")
	else
		options+=(-machine q35 -bios /usr/share/ovmf/OVMF.fd) # systemd wants UEFI for a TPM2
	fi
	if [[ $3 == yes ]]; then
		mkdir "$work/$name.tpm"
		swtpm socket --tpm2 --tpmstate "dir=$work/$name.tpm" --ctrl "type=unixio,path=$sockets/$name" &
		for _ in {1..50}; do [[ -S $sockets/$name ]] && break; sleep 0.1; done
		options+=(-chardev "socket,id=tpm,path=$sockets/$name" -tpmdev "emulator,id=tpm0,chardev=tpm")
		if [[ $arch == arm64 ]]; then options+=(-device "tpm-tis-device,tpmdev=tpm0"); else options+=(-device "tpm-tis,tpmdev=tpm0"); fi
	fi
	"qemu-system-$machine" "${options[@]}" -accel kvm -accel hvf -accel tcg -cpu max -smp 2 -m 1536 -display none -monitor none \
		-serial "file:$work/$name.console" -drive "file=$work/$name.qcow2,if=virtio" \
		-device virtio-net-pci,netdev=net -netdev "user,id=net,hostfwd=tcp:127.0.0.1:$port-:22" \
		-smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:15080/" 2>"$work/$name.qemu" &
}
on() { # NAME COMMAND...
	local port=15022
	[[ $1 == second ]] && port=15023
	shift
	ssh -i "$work/ssh" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 root@127.0.0.1 "$@"
}
wait_for() {
	for _ in {1..60}; do
		if on "$1" cloud-init status --wait >/dev/null 2>&1; then return; fi
		sleep 2
	done
	echo "The $1 machine did not start."
	exit 1
}

echo "== Start two virtual machines"
boot first 15022 "$tpm"
boot second 15023 no
for machine_name in first second; do
	wait_for "$machine_name"
	tar --no-xattrs -C "$work/share" -cf - . | on "$machine_name" 'mkdir -p /root/share && tar -C /root/share -xf - --no-same-owner'
done

echo "== docs/linux.md on the first"
on first bash /root/share/guest.sh install "$tpm"
echo "== The first starts again"
before=$(on first cat /proc/sys/kernel/random/boot_id)
on first systemctl reboot || true
for _ in {1..60}; do
	sleep 2
	[[ $(on first cat /proc/sys/kernel/random/boot_id 2>/dev/null || true) =~ ^$|^$before$ ]] || break
done
on first bash /root/share/guest.sh after-reboot

echo "== docs/from-nothing.md on the second, with a backup, a recovery key and the config"
on first tar -C /root/kept -cf - . | on second 'mkdir -p /root/kept && tar -C /root/kept -xf -'
on first systemctl poweroff || true
on second bash /root/share/guest.sh rebuild "$tpm"
echo "The service and both guides work."
