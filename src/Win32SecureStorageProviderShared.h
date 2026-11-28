// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef SHARED_CORE_WIN32_SECURE_STORAGE_PROVIDER_SHARED_H
#define SHARED_CORE_WIN32_SECURE_STORAGE_PROVIDER_SHARED_H

#include <string>
#include <string_view>

class Win32SecureStorageProviderShared
{
public:
    static bool SetSecureString(
        const std::string& strStorageDirectory,
        const std::wstring& wszDescription,
        const std::string_view& strKey,
        const std::string& strValue);
    static std::string GetSecureString(
        const std::string& strStorageDirectory,
        const std::string_view& strKey,
        const std::string& strDefaultValue);
    static void RemoveSecureString(
        const std::string& strStorageDirectory,
        const std::string_view& strKey);
};

#endif // SHARED_CORE_WIN32_SECURE_STORAGE_PROVIDER_SHARED_H
