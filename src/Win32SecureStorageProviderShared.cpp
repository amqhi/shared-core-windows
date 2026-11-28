// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "Win32SecureStorageProviderShared.h"

#include "Win32PlatformUtilsShared.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <wincrypt.h>

namespace
{
// Stores a DPAPI blob encrypted for the current Win32 user in storage_directory/secure.
// Any process running as that user can decrypt the file.
// Deleting this directory deletes the stored values.
constexpr std::uintmax_t kMaxBlobBytes = 8u * 1024u * 1024u;

std::string HexEncode(std::string_view strBytes)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string strText(strBytes.size() * 2, '\0');
    for (std::size_t index = 0; index < strBytes.size(); ++index)
    {
        const auto bValue = static_cast<unsigned char>(strBytes[index]);
        strText[index * 2] = kHex[bValue >> 4];
        strText[index * 2 + 1] = kHex[bValue & 0x0f];
    }
    return strText;
}

std::filesystem::path BlobPath(const std::string& strStorageDirectory, std::string_view strKey)
{
    const std::wstring wszDirectory = Win32PlatformUtilsShared::WideFromUtf8(strStorageDirectory);
    if (wszDirectory.empty())
    {
        return {};
    }
    return std::filesystem::path(wszDirectory) / L"secure" / (HexEncode(strKey) + ".bin");
}

bool MoveFileReplacing(const std::filesystem::path& pathTemporary, const std::filesystem::path& pathDestination)
{
    if (MoveFileExW(
            pathTemporary.c_str(),
            pathDestination.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0)
    {
        return true;
    }

    std::error_code error;
    std::filesystem::remove(pathTemporary, error);
    return false;
}

bool WriteBlob(const std::filesystem::path& pathDestination, const char* pchData, std::size_t cbData)
{
    std::error_code error;
    std::filesystem::create_directories(pathDestination.parent_path(), error);
    if (error)
    {
        return false;
    }

    const std::filesystem::path pathTemporary = pathDestination.wstring() + L".tmp";
    {
        std::ofstream output(pathTemporary, std::ios::binary | std::ios::trunc);
        if (!output)
        {
            return false;
        }
        if (cbData > 0)
        {
            output.write(pchData, static_cast<std::streamsize>(cbData));
        }
        output.close();
        if (!output)
        {
            std::filesystem::remove(pathTemporary, error);
            return false;
        }
    }
    return MoveFileReplacing(pathTemporary, pathDestination);
}
}

bool Win32SecureStorageProviderShared::SetSecureString(
    const std::string& strStorageDirectory,
    const std::wstring& wszDescription,
    const std::string_view& strKey,
    const std::string& strValue)
{
    const std::filesystem::path pathBlob = BlobPath(strStorageDirectory, strKey);
    if (pathBlob.empty() || strValue.size() > static_cast<std::size_t>(0xffffffffu))
    {
        return false;
    }

    DATA_BLOB blobInput{};
    blobInput.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(strValue.data()));
    blobInput.cbData = static_cast<DWORD>(strValue.size());

    const LPCWSTR pwszDescription = wszDescription.empty() ? nullptr : wszDescription.c_str();
    DATA_BLOB blobEncrypted{};
    if (!CryptProtectData(
            &blobInput,
            pwszDescription,
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &blobEncrypted))
    {
        return false;
    }

    const bool bWritten = WriteBlob(
        pathBlob,
        reinterpret_cast<const char*>(blobEncrypted.pbData),
        blobEncrypted.cbData);
    LocalFree(blobEncrypted.pbData);
    return bWritten;
}

std::string Win32SecureStorageProviderShared::GetSecureString(
    const std::string& strStorageDirectory,
    const std::string_view& strKey,
    const std::string& strDefaultValue)
{
    const std::filesystem::path pathBlob = BlobPath(strStorageDirectory, strKey);
    if (pathBlob.empty())
    {
        return strDefaultValue;
    }

    std::error_code error;
    const auto cbFile = std::filesystem::file_size(pathBlob, error);
    if (error || cbFile == 0 || cbFile > kMaxBlobBytes)
    {
        return strDefaultValue;
    }

    std::ifstream input(pathBlob, std::ios::binary);
    if (!input)
    {
        return strDefaultValue;
    }
    std::string strBytes(static_cast<std::size_t>(cbFile), '\0');
    input.read(strBytes.data(), static_cast<std::streamsize>(strBytes.size()));
    if (!input)
    {
        return strDefaultValue;
    }

    DATA_BLOB blobEncrypted{};
    blobEncrypted.pbData = reinterpret_cast<BYTE*>(strBytes.data());
    blobEncrypted.cbData = static_cast<DWORD>(strBytes.size());

    DATA_BLOB blobPlain{};
    if (!CryptUnprotectData(
            &blobEncrypted,
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &blobPlain))
    {
        return strDefaultValue;
    }

    std::string strValue;
    if (blobPlain.pbData != nullptr && blobPlain.cbData > 0)
    {
        strValue.assign(reinterpret_cast<const char*>(blobPlain.pbData), blobPlain.cbData);
    }
    LocalFree(blobPlain.pbData);
    return strValue;
}

void Win32SecureStorageProviderShared::RemoveSecureString(
    const std::string& strStorageDirectory,
    const std::string_view& strKey)
{
    const std::filesystem::path pathBlob = BlobPath(strStorageDirectory, strKey);
    if (pathBlob.empty())
    {
        return;
    }
    std::error_code error;
    std::filesystem::remove(pathBlob, error);
}
