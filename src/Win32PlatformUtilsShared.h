// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef SHARED_CORE_WIN32_PLATFORM_UTILS_SHARED_H
#define SHARED_CORE_WIN32_PLATFORM_UTILS_SHARED_H

#include <string>
#include <string_view>

class Win32PlatformUtilsShared
{
public:
    [[nodiscard]] static std::string GetFileSha256Checksum(const std::string& strFilePath);
    [[nodiscard]] static std::string GetDeviceName();
    [[nodiscard]] static std::wstring WideFromUtf8(std::string_view strText);
};

#endif // SHARED_CORE_WIN32_PLATFORM_UTILS_SHARED_H
