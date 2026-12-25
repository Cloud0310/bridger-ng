# Include this recipe or symlink this directory into package/bridger-ng.
BRIDGER_SRC:=$(realpath $(dir $(realpath $(lastword $(MAKEFILE_LIST))))/..)
include $(TOPDIR)/rules.mk

PKG_NAME:=bridger-ng
PKG_VERSION:=1.0
PKG_RELEASE:=4
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
BRIDGER_FILES:=$(addprefix $(BRIDGER_SRC)/,LICENSE meson.build meson.options src include bpf)
PKG_FILE_DEPENDS+=$(BRIDGER_FILES) $(BRIDGER_SRC)/openwrt

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/meson.mk
include $(INCLUDE_DIR)/bpf.mk

define Package/bridger-ng
  SECTION:=utils
  CATEGORY:=Base system
  TITLE:=Event-driven bridge forwarding accelerator
  CONFLICTS:=bridger
  DEPENDS:=+libbpf +libubox +libubus +libuci +libnl-tiny \
	+DEBUG:libasan +DEBUG:liblsan \
	+kmod-sched-core +kmod-sched-flower +kmod-sched-bpf +kmod-tun $(BPF_DEPENDS)
endef

define Package/bridger-ng/conffiles
/etc/config/bridger
endef

define Build/Prepare
	$(CP) $(BRIDGER_FILES) $(PKG_BUILD_DIR)/
endef

MESON_ARGS += \
	-Dbpf_clang=$(CLANG) \
	-Dbpf_includes=$(TOOLCHAIN_ROOT_DIR)/include,$(STAGING_DIR)/usr/include

define Package/bridger-ng/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/lib/bpf $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/sbin/bridger-ng $(1)/usr/sbin/
	$(INSTALL_DATA) $(PKG_INSTALL_DIR)/lib/bpf/bridger-ng*-bpf.o $(1)/lib/bpf/
	$(LLVM_STRIP) --strip-debug $(1)/lib/bpf/*.o
	$(INSTALL_DATA) $(BRIDGER_SRC)/openwrt/files/bridger.conf $(1)/etc/config/bridger
	$(INSTALL_BIN) $(BRIDGER_SRC)/openwrt/files/bridger.init $(1)/etc/init.d/bridger
endef

$(eval $(call BuildPackage,bridger-ng))
