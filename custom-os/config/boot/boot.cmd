# R28S-OS U-Boot boot script for FriendlyElec NanoPi R28S (RK3528A)

if test -z "${boot_dev}"; then
	setenv boot_dev ${devtype}
fi

if test -z "${boot_dev}"; then
	setenv boot_dev mmc
fi

if test -z "${dev_num}"; then
	setenv dev_num ${devnum}
	if test -z "${dev_num}"; then
		setenv dev_num 0
	fi
fi

if test -z "${boot_part}"; then
	setenv boot_part ${dev_num}:1
fi

if test -z "${console}"; then
	setenv console ttyS0,1500000n8
fi

if test -z "${fdtfile}"; then
	setenv fdtfile rockchip/rk3528-nanopi-r28s.dtb
fi

if fatload ${boot_dev} ${boot_part} ${scriptaddr} uEnv.txt; then
	echo "Loading uEnv.txt..."
	env import -t ${scriptaddr} ${filesize}
fi

if test -z "${root_label}"; then
	setenv root_arg LABEL=R28SROOT
else
	setenv root_arg LABEL=${root_label}
fi

setenv bootargs "console=${console} root=${root_arg} rootfstype=ext4 rootwait rw cgroup_enable=memory swapaccount=1 cgroup_no_v1=all psi=1 usbcore.autosuspend=-1 ${extra_bootargs}"
echo "Bootargs: ${bootargs}"

echo "Loading DTB: dtbs/${fdtfile}"
fatload ${boot_dev} ${boot_part} ${fdt_addr_r} dtbs/${fdtfile}

echo "Loading Kernel: Image"
fatload ${boot_dev} ${boot_part} ${kernel_addr_r} Image

if fatload ${boot_dev} ${boot_part} ${ramdisk_addr_r} uInit; then
	echo "Loading initramfs: uInit"
	booti ${kernel_addr_r} ${ramdisk_addr_r} ${fdt_addr_r}
else
	echo "No uInit found; booting kernel directly"
	booti ${kernel_addr_r} - ${fdt_addr_r}
fi
