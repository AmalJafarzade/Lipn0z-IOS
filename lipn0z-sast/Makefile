SDK = $(shell xcrun --sdk iphoneos --show-sdk-path)
CC = $(shell xcrun --sdk iphoneos -f clang)

all: lipn0z-sast

lipn0z-sast: lipn0z-sast.m
	$(CC) -arch arm64 -isysroot $(SDK) -miphoneos-version-min=15.0 \
		-fobjc-arc -framework Foundation -o $@ $<
	ldid -Ssast.entitlements $@

deb: lipn0z-sast
	rm -rf deb-pkg
	mkdir -p deb-pkg/DEBIAN deb-pkg/usr/local/bin
	cp lipn0z-sast deb-pkg/usr/local/bin/
	cp DEBIAN-control deb-pkg/DEBIAN/control
	dpkg-deb --root-owner-group -b deb-pkg lipn0z-sast.deb

clean:
	rm -rf lipn0z-sast deb-pkg

.PHONY: all deb clean
