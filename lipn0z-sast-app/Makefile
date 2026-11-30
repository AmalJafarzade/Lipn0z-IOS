APP_NAME = LipnozSAST
BUNDLE_ID = com.lipn0z.sast-app
VERSION = 1.0
MIN_IOS = 15.0

SDK = $(shell xcrun --sdk iphoneos --show-sdk-path)
SWIFTC = $(shell xcrun --find swiftc)
TARGET = arm64-apple-ios$(MIN_IOS)

SWIFT_FILES = \
	LipnozSAST/AppDelegate.swift \
	LipnozSAST/SceneDelegate.swift \
	LipnozSAST/Theme/SASTheme.swift \
	LipnozSAST/Scanner/Finding.swift \
	LipnozSAST/Scanner/AppScanner.swift \
	LipnozSAST/Scanner/IPAInstaller.swift \
	LipnozSAST/Views/MainTabController.swift \
	LipnozSAST/Views/AppListViewController.swift \
	LipnozSAST/Views/ScanResultViewController.swift \
	LipnozSAST/Views/BatchScanViewController.swift \
	LipnozSAST/Views/IPAScanViewController.swift

SWIFTFLAGS = \
	-target $(TARGET) \
	-sdk $(SDK) \
	-O \
	-parse-as-library \
	-Xlinker -rpath -Xlinker /usr/lib/swift \
	-Xlinker -rpath -Xlinker @executable_path/Frameworks

BUILD_DIR = build
APP_DIR = $(BUILD_DIR)/$(APP_NAME).app
DEB_DIR = $(BUILD_DIR)/deb

.PHONY: all app deb clean install

all: deb

app: $(APP_DIR)/$(APP_NAME)

$(APP_DIR)/$(APP_NAME): $(SWIFT_FILES)
	@mkdir -p $(APP_DIR)
	$(SWIFTC) $(SWIFTFLAGS) -module-name $(APP_NAME) -o $@ $(SWIFT_FILES)
	cp Info.plist $(APP_DIR)/Info.plist
	xcrun --sdk iphoneos ibtool --compile $(APP_DIR)/LaunchScreen.storyboardc LaunchScreen.storyboard --target-device iphone --minimum-deployment-target $(MIN_IOS)
	cp icons/*.png $(APP_DIR)/ 2>/dev/null || true
	ldid -Ssast.entitlements $(APP_DIR)/$(APP_NAME)

$(BUILD_DIR)/lipn0z-install: install-helper.c
	xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=$(MIN_IOS) -isysroot $(SDK) -o $@ install-helper.c
	ldid -S $@

deb: app $(BUILD_DIR)/lipn0z-install
	@mkdir -p $(DEB_DIR)/DEBIAN
	@mkdir -p $(DEB_DIR)/Applications
	@mkdir -p $(DEB_DIR)/usr/local/bin
	@cp -R $(APP_DIR) $(DEB_DIR)/Applications/
	@cp $(BUILD_DIR)/lipn0z-install $(DEB_DIR)/usr/local/bin/lipn0z-install
	@chmod 6755 $(DEB_DIR)/usr/local/bin/lipn0z-install
	@cp postinst $(DEB_DIR)/DEBIAN/postinst
	@chmod 755 $(DEB_DIR)/DEBIAN/postinst
	@echo "Package: $(BUNDLE_ID)" > $(DEB_DIR)/DEBIAN/control
	@echo "Name: Lipn0z SAST" >> $(DEB_DIR)/DEBIAN/control
	@echo "Version: $(VERSION)" >> $(DEB_DIR)/DEBIAN/control
	@echo "Architecture: iphoneos-arm" >> $(DEB_DIR)/DEBIAN/control
	@echo "Description: Static Application Security Tester for iOS" >> $(DEB_DIR)/DEBIAN/control
	@echo "Maintainer: Lipn0z" >> $(DEB_DIR)/DEBIAN/control
	@echo "Section: Utilities" >> $(DEB_DIR)/DEBIAN/control
	@echo "Depends: firmware (>= 15.0)" >> $(DEB_DIR)/DEBIAN/control
	dpkg-deb -b $(DEB_DIR) $(BUILD_DIR)/$(BUNDLE_ID)_$(VERSION)_iphoneos-arm.deb

clean:
	rm -rf $(BUILD_DIR)

install: deb
	scp -P 2222 $(BUILD_DIR)/$(BUNDLE_ID)_$(VERSION)_iphoneos-arm.deb root@localhost:/tmp/
	ssh -p 2222 root@localhost "dpkg -i /tmp/$(BUNDLE_ID)_$(VERSION)_iphoneos-arm.deb && uicache -p /Applications/$(APP_NAME).app"
