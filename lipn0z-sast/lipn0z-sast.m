#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <spawn.h>
#import <mach-o/loader.h>
#import <mach-o/fat.h>

#define PURPLE "\033[0;35m"
#define RED    "\033[0;31m"
#define YELLOW "\033[0;33m"
#define GREEN  "\033[0;32m"
#define CYAN   "\033[0;36m"
#define BOLD   "\033[1m"
#define RESET  "\033[0m"

#define SEV_CRITICAL "CRITICAL"
#define SEV_HIGH     "HIGH"
#define SEV_MEDIUM   "MEDIUM"
#define SEV_LOW      "LOW"
#define SEV_INFO     "INFO"

typedef struct {
    int critical;
    int high;
    int medium;
    int low;
    int info;
} FindingCounts;

static FindingCounts counts = {0};

static void printBanner(void) {
    printf(PURPLE BOLD
    "\n"
    "  ██╗     ██╗██████╗ ███╗   ██╗ ██████╗ ███████╗\n"
    "  ██║     ██║██╔══██╗████╗  ██║██╔═══██╗╚══███╔╝\n"
    "  ██║     ██║██████╔╝██╔██╗ ██║██║   ██║  ███╔╝ \n"
    "  ██║     ██║██╔═══╝ ██║╚██╗██║██║   ██║ ███╔╝  \n"
    "  ███████╗██║██║     ██║ ╚████║╚██████╔╝███████╗\n"
    "  ╚══════╝╚═╝╚═╝     ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝\n"
    RESET
    PURPLE "              SAST — Static App Security Tester\n"
    "              Educational Jailbreak Security Tool\n" RESET
    "\n");
}

static void finding(const char *sev, const char *category, const char *fmt, ...) {
    const char *color = CYAN;
    if (strcmp(sev, SEV_CRITICAL) == 0) { color = RED BOLD; counts.critical++; }
    else if (strcmp(sev, SEV_HIGH) == 0) { color = RED; counts.high++; }
    else if (strcmp(sev, SEV_MEDIUM) == 0) { color = YELLOW; counts.medium++; }
    else if (strcmp(sev, SEV_LOW) == 0) { color = GREEN; counts.low++; }
    else { color = CYAN; counts.info++; }

    printf("  %s[%s]" RESET " " BOLD "[%s]" RESET " ", color, sev, category);
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
}

// MARK: - Info.plist Analysis
static void analyzePlist(NSString *appPath, NSString *appName) {
    NSString *plistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (!plist) return;

    // ATS (App Transport Security)
    NSDictionary *ats = plist[@"NSAppTransportSecurity"];
    if (ats) {
        if ([ats[@"NSAllowsArbitraryLoads"] boolValue]) {
            finding(SEV_HIGH, "ATS", "NSAllowsArbitraryLoads = YES — all HTTP traffic allowed");
        }
        if ([ats[@"NSAllowsArbitraryLoadsInWebContent"] boolValue]) {
            finding(SEV_MEDIUM, "ATS", "NSAllowsArbitraryLoadsInWebContent = YES — WebView HTTP allowed");
        }
        NSDictionary *domains = ats[@"NSExceptionDomains"];
        if (domains.count > 0) {
            for (NSString *domain in domains) {
                NSDictionary *config = domains[domain];
                if ([config[@"NSExceptionAllowsInsecureHTTPLoads"] boolValue]) {
                    finding(SEV_MEDIUM, "ATS", "HTTP exception for domain: %s", domain.UTF8String);
                }
                if ([config[@"NSExceptionMinimumTLSVersion"] isEqualToString:@"TLSv1.0"]) {
                    finding(SEV_HIGH, "ATS", "TLS 1.0 allowed for: %s", domain.UTF8String);
                }
            }
        }
    } else {
        finding(SEV_INFO, "ATS", "No NSAppTransportSecurity — default secure settings");
    }

    // URL Schemes
    NSArray *urlTypes = plist[@"CFBundleURLTypes"];
    if (urlTypes.count > 0) {
        for (NSDictionary *urlType in urlTypes) {
            NSArray *schemes = urlType[@"CFBundleURLSchemes"];
            for (NSString *scheme in schemes) {
                finding(SEV_INFO, "URL-SCHEME", "Registered: %s://", scheme.UTF8String);
            }
        }
    }

    // Queried URL Schemes
    NSArray *queriedSchemes = plist[@"LSApplicationQueriesSchemes"];
    if (queriedSchemes.count > 5) {
        finding(SEV_LOW, "PRIVACY", "Queries %lu URL schemes — possible app fingerprinting",
                (unsigned long)queriedSchemes.count);
    }

    // Background Modes
    NSArray *bgModes = plist[@"UIBackgroundModes"];
    if (bgModes) {
        for (NSString *mode in bgModes) {
            if ([mode isEqualToString:@"location"]) {
                finding(SEV_MEDIUM, "PRIVACY", "Background location tracking enabled");
            }
            if ([mode isEqualToString:@"audio"]) {
                finding(SEV_LOW, "PRIVACY", "Background audio — could be used for covert recording");
            }
        }
    }

    // Exported activities / document types
    NSArray *docTypes = plist[@"CFBundleDocumentTypes"];
    if (docTypes.count > 0) {
        finding(SEV_INFO, "EXPORT", "Handles %lu document types", (unsigned long)docTypes.count);
    }

    // Privacy descriptions (checks what permissions app requests)
    NSArray *privacyKeys = @[
        @"NSCameraUsageDescription",
        @"NSMicrophoneUsageDescription",
        @"NSLocationWhenInUseUsageDescription",
        @"NSLocationAlwaysUsageDescription",
        @"NSContactsUsageDescription",
        @"NSPhotoLibraryUsageDescription",
        @"NSCalendarsUsageDescription",
        @"NSHealthShareUsageDescription",
        @"NSMotionUsageDescription",
        @"NSFaceIDUsageDescription",
        @"NSBluetoothAlwaysUsageDescription",
        @"NSSpeechRecognitionUsageDescription",
        @"NSLocalNetworkUsageDescription",
        @"NSUserTrackingUsageDescription"
    ];
    NSMutableArray *requested = [NSMutableArray array];
    for (NSString *key in privacyKeys) {
        if (plist[key]) {
            NSString *shortKey = [key stringByReplacingOccurrencesOfString:@"NS" withString:@""];
            shortKey = [shortKey stringByReplacingOccurrencesOfString:@"UsageDescription" withString:@""];
            [requested addObject:shortKey];
        }
    }
    if (requested.count > 0) {
        finding(SEV_INFO, "PERMISSIONS", "Requests: %s",
                [requested componentsJoinedByString:@", "].UTF8String);
    }
    if (requested.count > 5) {
        finding(SEV_MEDIUM, "PRIVACY", "Excessive permissions: %lu privacy keys requested",
                (unsigned long)requested.count);
    }
}

// MARK: - Entitlements Analysis
static NSString *runCommand(const char *cmd, char *const args[]) {
    int pipefd[2];
    if (pipe(pipefd) == -1) return nil;

    pid_t pid;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);

    extern char **environ;
    int ret = posix_spawn(&pid, cmd, &actions, NULL, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);

    if (ret != 0) { close(pipefd[0]); return nil; }

    NSMutableData *output = [NSMutableData data];
    char buf[4096];
    ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        [output appendBytes:buf length:n];
    }
    close(pipefd[0]);

    int status;
    waitpid(pid, &status, 0);
    if (output.length == 0) return nil;
    return [[NSString alloc] initWithData:output encoding:NSUTF8StringEncoding];
}

static void analyzeEntitlements(NSString *binaryPath) {
    char *args[] = {"/usr/bin/ldid", "-e", (char *)binaryPath.UTF8String, NULL};
    NSString *entStr = runCommand("/usr/bin/ldid", args);
    if (!entStr || entStr.length == 0) {
        finding(SEV_INFO, "ENTITLEMENTS", "No entitlements found (unsigned or stripped)");
        return;
    }
    NSDictionary *ents = nil;
    @try {
        NSData *plistData = [entStr dataUsingEncoding:NSUTF8StringEncoding];
        ents = [NSPropertyListSerialization propertyListWithData:plistData options:0 format:NULL error:nil];
    } @catch (NSException *e) {
        return;
    }
    if (!ents) return;

    // Dangerous entitlements
    NSDictionary *dangerousEnts = @{
        @"com.apple.private.security.no-container": @"CRITICAL — No sandbox container!",
        @"com.apple.private.security.no-sandbox": @"CRITICAL — Sandbox completely disabled!",
        @"platform-application": @"HIGH — Platform app privileges",
        @"get-task-allow": @"MEDIUM — Debuggable (get-task-allow)",
        @"com.apple.private.security.system-application": @"HIGH — System app privileges",
        @"com.apple.springboard.debugapplications": @"HIGH — Can debug other apps",
        @"com.apple.private.mobileinstall.allowedSPI": @"HIGH — Can install apps",
        @"com.apple.private.persona-mgmt": @"MEDIUM — Persona management access",
        @"com.apple.keystore.access-keychain-keys": @"MEDIUM — Keychain key access",
        @"com.apple.keystore.device": @"MEDIUM — Device keystore access",
        @"com.apple.private.tcc.allow": @"HIGH — TCC bypass entitlement",
        @"com.apple.rootless.storage.TCC": @"CRITICAL — Rootless TCC storage access",
        @"com.apple.security.exception.files.absolute-path.read-write": @"HIGH — Arbitrary file R/W",
        @"task_for_pid-allow": @"CRITICAL — Can read/write any process memory",
    };

    for (NSString *ent in dangerousEnts) {
        if (ents[ent]) {
            NSString *desc = dangerousEnts[ent];
            const char *sev = SEV_INFO;
            if ([desc hasPrefix:@"CRITICAL"]) sev = SEV_CRITICAL;
            else if ([desc hasPrefix:@"HIGH"]) sev = SEV_HIGH;
            else if ([desc hasPrefix:@"MEDIUM"]) sev = SEV_MEDIUM;
            finding(sev, "ENTITLEMENT", "%s", desc.UTF8String);
        }
    }

    // Keychain access groups
    NSArray *keychainGroups = ents[@"keychain-access-groups"];
    if (keychainGroups.count > 0) {
        finding(SEV_INFO, "KEYCHAIN", "Access groups: %s",
                [keychainGroups componentsJoinedByString:@", "].UTF8String);
    }

    // Inter-app communication
    NSArray *appGroups = ents[@"com.apple.security.application-groups"];
    if (appGroups.count > 0) {
        finding(SEV_INFO, "APP-GROUPS", "Shared groups: %s",
                [appGroups componentsJoinedByString:@", "].UTF8String);
    }
}

// MARK: - Binary Security Analysis
static void analyzeBinary(NSString *binaryPath) {
    NSData *binData = [NSData dataWithContentsOfFile:binaryPath options:NSDataReadingMappedIfSafe error:nil];
    if (!binData || binData.length < sizeof(struct mach_header_64)) return;

    const uint8_t *bytes = binData.bytes;
    uint32_t magic = *(uint32_t *)bytes;

    const struct mach_header_64 *header = NULL;
    if (magic == MH_MAGIC_64) {
        header = (const struct mach_header_64 *)bytes;
    } else if (magic == FAT_CIGAM || magic == FAT_MAGIC) {
        finding(SEV_INFO, "BINARY", "Fat binary (universal)");
        return;
    } else {
        return;
    }

    // PIE check
    if (!(header->flags & MH_PIE)) {
        finding(SEV_HIGH, "BINARY", "Not compiled with PIE — ASLR disabled!");
    } else {
        finding(SEV_INFO, "BINARY", "PIE enabled (ASLR active)");
    }

    // Check for stack canaries, ARC, etc via load commands
    BOOL hasStackCanary = NO;
    BOOL hasARC = NO;
    BOOL hasRestrict = NO;
    BOOL hasRPath = NO;
    NSMutableArray *dylibs = [NSMutableArray array];

    uint32_t offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds && offset < binData.length; i++) {
        const struct load_command *cmd = (const struct load_command *)(bytes + offset);
        if (offset + sizeof(struct load_command) > binData.length) break;

        if (cmd->cmd == LC_LOAD_DYLIB || cmd->cmd == LC_LOAD_WEAK_DYLIB) {
            const struct dylib_command *dylib = (const struct dylib_command *)(bytes + offset);
            uint32_t nameOffset = dylib->dylib.name.offset;
            if (offset + nameOffset < binData.length) {
                const char *name = (const char *)(bytes + offset + nameOffset);
                NSString *libName = [NSString stringWithUTF8String:name];
                if (libName) {
                    [dylibs addObject:libName];
                    if ([libName containsString:@"libclang_rt"]) hasStackCanary = YES;
                    if ([libName containsString:@"libobjc"]) hasARC = YES;
                }
            }
        }
        if (cmd->cmd == LC_RPATH) hasRPath = YES;

        offset += cmd->cmdsize;
    }

    if (!hasStackCanary) {
        finding(SEV_MEDIUM, "BINARY", "No stack canary detected");
    }
    if (!hasARC) {
        finding(SEV_LOW, "BINARY", "May not use ARC (manual retain/release)");
    }
    if (hasRPath) {
        finding(SEV_LOW, "BINARY", "Uses @rpath — potential dylib hijacking");
    }

    // Check for crypto/security libs
    for (NSString *lib in dylibs) {
        if ([lib containsString:@"CommonCrypto"]) {
            finding(SEV_INFO, "CRYPTO", "Uses CommonCrypto framework");
        }
        if ([lib containsString:@"Security.framework"]) {
            finding(SEV_INFO, "CRYPTO", "Uses Security framework");
        }
        if ([lib containsString:@"CryptoKit"] || [lib containsString:@"CryptoSwift"]) {
            finding(SEV_INFO, "CRYPTO", "Uses modern crypto library");
        }
    }
}

// MARK: - String Analysis (hardcoded secrets)
static void analyzeStrings(NSString *binaryPath) {
    NSData *binData = [NSData dataWithContentsOfFile:binaryPath options:NSDataReadingMappedIfSafe error:nil];
    if (!binData) return;

    const uint8_t *bytes = binData.bytes;
    NSUInteger len = binData.length;

    NSArray *secretPatterns = @[
        @"-----BEGIN.*PRIVATE KEY-----",
        @"-----BEGIN CERTIFICATE-----",
        @"AIza",
        @"AKIA",
        @"sk_live_",
        @"sk_test_",
        @"pk_live_",
        @"pk_test_",
        @"ghp_",
        @"gho_",
        @"xox[bpas]-",
        @"eyJ",
    ];

    NSArray *patternNames = @[
        @"Private Key",
        @"Certificate",
        @"Google API Key",
        @"AWS Access Key",
        @"Stripe Secret Key (Live)",
        @"Stripe Secret Key (Test)",
        @"Stripe Public Key (Live)",
        @"Stripe Public Key (Test)",
        @"GitHub Personal Token",
        @"GitHub OAuth Token",
        @"Slack Token",
        @"JWT Token",
    ];

    // Extract printable strings (min 8 chars)
    NSMutableArray *strings = [NSMutableArray array];
    NSMutableString *current = [NSMutableString string];
    for (NSUInteger i = 0; i < len; i++) {
        uint8_t c = bytes[i];
        if (c >= 0x20 && c < 0x7F) {
            [current appendFormat:@"%c", c];
        } else {
            if (current.length >= 8) {
                [strings addObject:[current copy]];
            }
            current = [NSMutableString string];
        }
    }

    // Check patterns
    for (NSUInteger pi = 0; pi < secretPatterns.count; pi++) {
        NSString *pattern = secretPatterns[pi];
        for (NSString *str in strings) {
            NSRange range = [str rangeOfString:pattern options:NSRegularExpressionSearch];
            if (range.location != NSNotFound) {
                NSString *preview = str;
                if (preview.length > 60) {
                    preview = [[preview substringToIndex:60] stringByAppendingString:@"..."];
                }
                finding(SEV_HIGH, "SECRETS", "Possible %s: %.60s",
                        [patternNames[pi] UTF8String], preview.UTF8String);
                break;
            }
        }
    }

    // Check for hardcoded URLs with credentials
    for (NSString *str in strings) {
        if ([str containsString:@"://"] && [str containsString:@"@"] &&
            ([str containsString:@"password"] || [str containsString:@"token"] ||
             [str containsString:@"secret"] || [str containsString:@"apikey"])) {
            NSString *preview = str;
            if (preview.length > 80) preview = [[preview substringToIndex:80] stringByAppendingString:@"..."];
            finding(SEV_HIGH, "SECRETS", "URL with embedded credentials: %s", preview.UTF8String);
        }
    }

    // Check for HTTP (non-HTTPS) URLs
    int httpCount = 0;
    for (NSString *str in strings) {
        if ([str hasPrefix:@"http://"] && ![str hasPrefix:@"http://localhost"] &&
            ![str hasPrefix:@"http://127.0.0.1"] && ![str hasPrefix:@"http://schemas"]) {
            httpCount++;
            if (httpCount <= 3) {
                NSString *preview = str;
                if (preview.length > 60) preview = [[preview substringToIndex:60] stringByAppendingString:@"..."];
                finding(SEV_MEDIUM, "NETWORK", "Plaintext HTTP URL: %s", preview.UTF8String);
            }
        }
    }
    if (httpCount > 3) {
        finding(SEV_MEDIUM, "NETWORK", "... and %d more HTTP URLs", httpCount - 3);
    }

    // Check for SQL queries (potential SQLi surface)
    int sqlCount = 0;
    for (NSString *str in strings) {
        if (([str containsString:@"SELECT "] || [str containsString:@"INSERT "] ||
             [str containsString:@"UPDATE "] || [str containsString:@"DELETE "]) &&
            [str containsString:@"%@"]) {
            sqlCount++;
            if (sqlCount == 1) {
                finding(SEV_HIGH, "SQLI", "SQL query with string interpolation detected");
            }
        }
    }
    if (sqlCount > 1) {
        finding(SEV_HIGH, "SQLI", "%d SQL queries with format strings (potential SQLi)", sqlCount);
    }
}

// MARK: - File System Analysis
static void analyzeFilesystem(NSString *appPath, NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];

    // Check for world-readable/writable files in app container
    NSString *containerBase = @"/var/mobile/Containers/Data/Application";
    NSArray *containers = [fm contentsOfDirectoryAtPath:containerBase error:nil];

    for (NSString *uuid in containers) {
        NSString *containerPath = [containerBase stringByAppendingPathComponent:uuid];
        NSString *metaPlist = [[containerPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"] stringByStandardizingPath];
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPlist];
        if (![meta[@"MCMMetadataIdentifier"] isEqualToString:bundleId]) continue;

        // Found the data container
        NSString *docsPath = [containerPath stringByAppendingPathComponent:@"Documents"];
        NSString *libPath = [containerPath stringByAppendingPathComponent:@"Library"];

        // Check for SQLite databases
        NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:containerPath];
        NSString *file;
        int sqliteCount = 0;
        int plistCount = 0;
        while ((file = [enumerator nextObject])) {
            NSString *fullPath = [containerPath stringByAppendingPathComponent:file];

            if ([file hasSuffix:@".sqlite"] || [file hasSuffix:@".db"] || [file hasSuffix:@".sqlite3"]) {
                sqliteCount++;
                // Check if world-readable
                struct stat st;
                if (stat(fullPath.UTF8String, &st) == 0) {
                    if (st.st_mode & S_IROTH) {
                        finding(SEV_MEDIUM, "STORAGE", "World-readable DB: %s", file.UTF8String);
                    }
                }
            }
            if ([file hasSuffix:@".plist"] && ![file hasPrefix:@"."]) {
                plistCount++;
                // Check plist for sensitive keys
                NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:fullPath];
                if (d) {
                    for (NSString *key in d) {
                        NSString *lk = key.lowercaseString;
                        if ([lk containsString:@"password"] || [lk containsString:@"token"] ||
                            [lk containsString:@"secret"] || [lk containsString:@"apikey"] ||
                            [lk containsString:@"auth_key"] || [lk containsString:@"session"]) {
                            id val = d[key];
                            if ([val isKindOfClass:[NSString class]] && [val length] > 0) {
                                finding(SEV_CRITICAL, "STORAGE", "Sensitive key '%s' in plist: %s",
                                        key.UTF8String, file.UTF8String);
                            }
                        }
                    }
                }
            }

            // Check for log files with sensitive data
            if ([file hasSuffix:@".log"] || [file hasSuffix:@".txt"]) {
                NSString *content = [NSString stringWithContentsOfFile:fullPath encoding:NSUTF8StringEncoding error:nil];
                if (content.length > 0) {
                    if ([content containsString:@"password"] || [content containsString:@"token"] ||
                        [content containsString:@"Bearer "]) {
                        finding(SEV_HIGH, "LOGGING", "Log file may contain credentials: %s", file.UTF8String);
                    }
                }
            }
        }

        if (sqliteCount > 0)
            finding(SEV_INFO, "STORAGE", "%d SQLite databases found in container", sqliteCount);
        if (plistCount > 0)
            finding(SEV_INFO, "STORAGE", "%d plist files in container", plistCount);

        // Check Keychain (can't directly read but check for common misconfig)
        NSString *prefsPath = [libPath stringByAppendingPathComponent:@"Preferences"];
        NSArray *prefs = [fm contentsOfDirectoryAtPath:prefsPath error:nil];
        for (NSString *pf in prefs) {
            NSString *pfull = [prefsPath stringByAppendingPathComponent:pf];
            NSDictionary *pd = [NSDictionary dictionaryWithContentsOfFile:pfull];
            if (!pd) continue;
            for (NSString *key in pd) {
                NSString *lk = key.lowercaseString;
                if ([lk containsString:@"password"] || [lk containsString:@"credential"]) {
                    finding(SEV_CRITICAL, "PREFS", "Credential in UserDefaults: %s = %s",
                            key.UTF8String, pf.UTF8String);
                }
            }
        }

        break;
    }
}

// MARK: - Jailbreak Detection Analysis
static void analyzeJailbreakDetection(NSString *binaryPath) {
    NSData *binData = [NSData dataWithContentsOfFile:binaryPath options:NSDataReadingMappedIfSafe error:nil];
    if (!binData) return;

    NSString *content = [[NSString alloc] initWithData:binData encoding:NSASCIIStringEncoding];
    if (!content) return;

    NSArray *jbPaths = @[
        @"/Applications/Cydia.app",
        @"/usr/sbin/sshd",
        @"/bin/bash",
        @"/usr/bin/ssh",
        @"/etc/apt",
        @"/private/var/lib/apt",
        @"/Library/MobileSubstrate",
        @"cydia://",
        @"/var/jb",
    ];

    NSArray *jbAPIs = @[
        @"canOpenURL",
        @"fork",
        @"stat64",
        @"dyld_get_image_name",
        @"_dyld_image_count",
        @"sysctl",
        @"getenv",
        @"DYLD_INSERT_LIBRARIES",
    ];

    int jbPathCount = 0;
    for (NSString *path in jbPaths) {
        if ([content containsString:path]) jbPathCount++;
    }

    int jbAPICount = 0;
    for (NSString *api in jbAPIs) {
        if ([content containsString:api]) jbAPICount++;
    }

    if (jbPathCount > 0 || jbAPICount > 2) {
        finding(SEV_INFO, "JB-DETECT", "Jailbreak detection: %d path checks, %d API checks",
                jbPathCount, jbAPICount);
        if (jbPathCount >= 5 && jbAPICount >= 3) {
            finding(SEV_INFO, "JB-DETECT", "Strong jailbreak detection implemented");
        } else if (jbPathCount > 0) {
            finding(SEV_LOW, "JB-DETECT", "Weak jailbreak detection (path checks only)");
        }
    } else {
        finding(SEV_LOW, "JB-DETECT", "No jailbreak detection found");
    }

    // SSL Pinning check
    if ([content containsString:@"SecTrustEvaluate"] || [content containsString:@"SSLSetPeerDomainName"] ||
        [content containsString:@"TrustKit"] || [content containsString:@"URLSessionPinning"] ||
        [content containsString:@"evaluateServerTrust"]) {
        finding(SEV_INFO, "SSL-PIN", "SSL pinning detected");
    } else {
        finding(SEV_MEDIUM, "SSL-PIN", "No SSL pinning — vulnerable to MITM");
    }
}

// MARK: - Scan single app
static void scanApp(NSString *appPath) {
    NSString *plistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (!plist) return;

    NSString *appName = plist[@"CFBundleDisplayName"] ?: plist[@"CFBundleName"] ?: @"Unknown";
    NSString *bundleId = plist[@"CFBundleIdentifier"] ?: @"Unknown";
    NSString *version = plist[@"CFBundleShortVersionString"] ?: @"?";
    NSString *execName = plist[@"CFBundleExecutable"] ?: @"";
    NSString *binaryPath = [appPath stringByAppendingPathComponent:execName];

    counts = (FindingCounts){0};

    printf("\n" PURPLE "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" RESET "\n");
    printf(BOLD "  📱 %s" RESET " v%s\n", appName.UTF8String, version.UTF8String);
    printf("  " CYAN "%s" RESET "\n", bundleId.UTF8String);
    printf(PURPLE "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" RESET "\n\n");

    printf(BOLD "  [Info.plist Analysis]\n" RESET);
    analyzePlist(appPath, appName);
    printf("\n");

    if ([[NSFileManager defaultManager] fileExistsAtPath:binaryPath]) {
        printf(BOLD "  [Entitlements Analysis]\n" RESET);
        analyzeEntitlements(binaryPath);
        printf("\n");

        printf(BOLD "  [Binary Security]\n" RESET);
        analyzeBinary(binaryPath);
        printf("\n");

        printf(BOLD "  [Hardcoded Secrets Scan]\n" RESET);
        analyzeStrings(binaryPath);
        printf("\n");

        printf(BOLD "  [Jailbreak Detection & SSL Pinning]\n" RESET);
        analyzeJailbreakDetection(binaryPath);
        printf("\n");
    }

    printf(BOLD "  [Data Storage Analysis]\n" RESET);
    analyzeFilesystem(appPath, bundleId);
    printf("\n");

    // Summary
    printf(PURPLE "  ┌─────────────────────────────────────┐\n" RESET);
    printf(PURPLE "  │" RESET BOLD " Scan Summary                        " PURPLE "│\n" RESET);
    printf(PURPLE "  ├─────────────────────────────────────┤\n" RESET);
    if (counts.critical > 0)
        printf(PURPLE "  │" RESET RED BOLD "  CRITICAL: %-3d                       " PURPLE "│\n" RESET, counts.critical);
    if (counts.high > 0)
        printf(PURPLE "  │" RESET RED "  HIGH:     %-3d                       " PURPLE "│\n" RESET, counts.high);
    if (counts.medium > 0)
        printf(PURPLE "  │" RESET YELLOW "  MEDIUM:   %-3d                       " PURPLE "│\n" RESET, counts.medium);
    if (counts.low > 0)
        printf(PURPLE "  │" RESET GREEN "  LOW:      %-3d                       " PURPLE "│\n" RESET, counts.low);
    printf(PURPLE "  │" RESET CYAN "  INFO:     %-3d                       " PURPLE "│\n" RESET, counts.info);
    printf(PURPLE "  └─────────────────────────────────────┘\n" RESET);
}

// MARK: - Main
int main(int argc, char *argv[]) {
    @autoreleasepool {
        printBanner();

        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *appsDir = @"/Applications";

        if (argc > 1) {
            // Scan specific app
            NSString *target = [NSString stringWithUTF8String:argv[1]];
            if ([fm fileExistsAtPath:target]) {
                scanApp(target);
            } else {
                // Search by name or bundle ID
                NSArray *apps = [fm contentsOfDirectoryAtPath:appsDir error:nil];
                BOOL found = NO;
                for (NSString *app in apps) {
                    if (![app hasSuffix:@".app"]) continue;
                    NSString *appPath = [appsDir stringByAppendingPathComponent:app];
                    NSString *plistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
                    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
                    NSString *bundleId = plist[@"CFBundleIdentifier"] ?: @"";
                    NSString *name = plist[@"CFBundleDisplayName"] ?: plist[@"CFBundleName"] ?: @"";
                    if ([bundleId containsString:target] || [name localizedCaseInsensitiveContainsString:target] ||
                        [app localizedCaseInsensitiveContainsString:target]) {
                        scanApp(appPath);
                        found = YES;
                    }
                }
                if (!found) {
                    printf(RED "  App not found: %s\n" RESET, argv[1]);
                    printf("  Usage: lipn0z-sast [app-name | bundle-id | /path/to/App.app]\n");
                    printf("  Or run without arguments to scan all apps.\n");
                }
            }
        } else {
            // List all apps and let user choose, or scan all
            printf(BOLD "  Scanning all installed applications...\n\n" RESET);

            NSArray *apps = [fm contentsOfDirectoryAtPath:appsDir error:nil];
            int scanned = 0;
            for (NSString *app in [apps sortedArrayUsingSelector:@selector(compare:)]) {
                if (![app hasSuffix:@".app"]) continue;
                NSString *appPath = [appsDir stringByAppendingPathComponent:app];
                NSString *plistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
                if (![fm fileExistsAtPath:plistPath]) continue;
                scanApp(appPath);
                scanned++;
            }

            printf("\n" PURPLE BOLD "  ═══════════════════════════════════════\n");
            printf("  Total: %d applications scanned\n", scanned);
            printf("  ═══════════════════════════════════════\n" RESET);
        }
    }
    return 0;
}
