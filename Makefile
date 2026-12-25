ARCHS = armv6 armv7 arm64
TARGET = iphone:12.4:3.0

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = LegacyWiFiFix

$(TWEAK_NAME)_FILES = src/Tweak.x
$(TWEAK_NAME)_FRAMEWORKS = CoreFoundation
$(TWEAK_NAME)_LIBRARIES = System

include $(THEOS_MAKE_PATH)/tweak.mk

# launchd refuses to load a plist not owned by root, and files copied from
# layout/ keep the owner of the checkout.
before-package::
	$(ECHO_NOTHING)$(FAKEROOT) chown -R 0:0 "$(THEOS_STAGING_DIR)"$(ECHO_END)
