#import <Cocoa/Cocoa.h>
#include "file_dialog.hpp"
#include <sstream>

namespace sidelio::ui {

std::string open_file_dialog(const std::string& title, const std::vector<FileFilter>& filters) {
    @autoreleasepool {
        NSOpenPanel* panel = [NSOpenPanel openPanel];
        [panel setTitle:[NSString stringWithUTF8String:title.c_str()]];
        [panel setCanChooseFiles:YES];
        [panel setCanChooseDirectories:NO];
        [panel setAllowsMultipleSelection:NO];

        NSMutableArray<NSString*>* exts = [NSMutableArray array];
        for (const auto& f : filters) {
            std::stringstream ss(f.extensions);
            std::string ext;
            while (std::getline(ss, ext, ',')) {
                if (!ext.empty()) [exts addObject:[NSString stringWithUTF8String:ext.c_str()]];
            }
        }
        if ([exts count] > 0) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            [panel setAllowedFileTypes:exts];
#pragma clang diagnostic pop
        }
        if ([panel runModal] == NSModalResponseOK) {
            NSURL* url = [[panel URLs] firstObject];
            if (url && [url path]) {
                return std::string([[url path] UTF8String]);
            }
        }
        return {};
    }
}

std::string save_file_dialog(const std::string& title, const std::string& default_name, const std::vector<FileFilter>&) {
    @autoreleasepool {
        NSSavePanel* panel = [NSSavePanel savePanel];
        [panel setTitle:[NSString stringWithUTF8String:title.c_str()]];
        if (!default_name.empty()) {
            [panel setNameFieldStringValue:[NSString stringWithUTF8String:default_name.c_str()]];
        }
        if ([panel runModal] == NSModalResponseOK) {
            NSURL* url = [panel URL];
            if (url && [url path]) {
                return std::string([[url path] UTF8String]);
            }
        }
        return {};
    }
}

void open_url_in_browser(const std::string& url) {
    @autoreleasepool {
        NSURL* nsurl = [NSURL URLWithString:[NSString stringWithUTF8String:url.c_str()]];
        if (nsurl) [[NSWorkspace sharedWorkspace] openURL:nsurl];
    }
}

} // namespace sidelio::ui
