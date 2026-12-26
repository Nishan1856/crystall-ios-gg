#import <CommonCrypto/CommonDigest.h>
#import "BaseAuthenticator.h"

@implementation LocalAuthenticator

+ (NSString *)offlineUUIDForUsername:(NSString *)username {
    // Match Java's UUID.nameUUIDFromBytes("OfflinePlayer:" + username), used by
    // Minecraft for offline-mode player identities. A fixed all-zero UUID makes
    // every local player the same identity and breaks per-player data/skins.
    NSData *name = [[@"OfflinePlayer:" stringByAppendingString:username] dataUsingEncoding:NSUTF8StringEncoding];
    uuid_t bytes;
    CC_MD5(name.bytes, (CC_LONG)name.length, bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x30; // UUID version 3 (MD5)
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:bytes];
    return uuid.UUIDString.lowercaseString;
}

- (void)loginWithCallback:(Callback)callback {
    NSString *username = [self.authData[@"input"] stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"];

    if (username.length < 3 || username.length > 16 ||
        [username rangeOfCharacterFromSet:allowed.invertedSet].location != NSNotFound) {
        callback(@"Minecraft usernames must be 3–16 letters, numbers, or underscores.", NO);
        return;
    }

    self.authData[@"oldusername"] = self.authData[@"username"] = username;
    self.authData[@"profileId"] = [LocalAuthenticator offlineUUIDForUsername:username];
    self.authData[@"expiresAt"] = @0;

    NSString *accountsDirectory = [NSString stringWithFormat:@"%s/accounts", getenv("AME_HOME")];
    NSError *directoryError = nil;
    if (![NSFileManager.defaultManager createDirectoryAtPath:accountsDirectory
                                 withIntermediateDirectories:YES
                                                  attributes:nil
                                                       error:&directoryError]) {
        callback(directoryError.localizedDescription, NO);
        return;
    }

    BOOL saved = [super saveChanges];
    // BaseAuthenticator already presents the detailed filesystem error when saving fails.
    callback(nil, saved);
}

- (void)refreshTokenWithCallback:(Callback)callback {
    // Nothing to do
    callback(nil, YES);
}

@end
