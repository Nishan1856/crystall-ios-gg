#import "BaseAuthenticator.h"

@implementation LocalAuthenticator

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
    // A local profile is an offline identity, not a Microsoft-authenticated account.
    self.authData[@"profileId"] = @"00000000-0000-0000-0000-000000000000";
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
