// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "Win32PlatformUtilsShared.h"

#include <array>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

namespace
{
std::string Utf8FromWide(std::wstring_view wszText)
{
    if (wszText.empty() || wszText.size() > static_cast<std::size_t>(INT_MAX))
    {
        return {};
    }

    const int cbUtf8 = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        wszText.data(),
        static_cast<int>(wszText.size()),
        nullptr,
        0,
        nullptr,
        nullptr);
    if (cbUtf8 <= 0)
    {
        return {};
    }

    std::string strUtf8(static_cast<std::size_t>(cbUtf8), '\0');
    if (WideCharToMultiByte(
            CP_UTF8,
            WC_ERR_INVALID_CHARS,
            wszText.data(),
            static_cast<int>(wszText.size()),
            strUtf8.data(),
            cbUtf8,
            nullptr,
            nullptr) <= 0)
    {
        return {};
    }
    return strUtf8;
}

std::ifstream OpenFile(const std::string& strFilePath)
{
    const std::wstring wszPath = Win32PlatformUtilsShared::WideFromUtf8(strFilePath);
    if (!wszPath.empty())
    {
        return std::ifstream(std::filesystem::path(wszPath), std::ios::binary);
    }
    return std::ifstream(std::filesystem::path(strFilePath), std::ios::binary);
}

struct Sha256Hash
{
    BCRYPT_ALG_HANDLE hAlgorithm = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<UCHAR> hashObject;

    ~Sha256Hash()
    {
        if (hHash != nullptr)
        {
            BCryptDestroyHash(hHash);
        }
        if (hAlgorithm != nullptr)
        {
            BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        }
    }

    bool Open()
    {
        if (BCryptOpenAlgorithmProvider(&hAlgorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        {
            return false;
        }

        DWORD cbObject = 0;
        DWORD cbResult = 0;
        if (BCryptGetProperty(
                hAlgorithm,
                BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&cbObject),
                sizeof(cbObject),
                &cbResult,
                0) != 0 ||
            cbObject == 0)
        {
            return false;
        }

        hashObject.resize(cbObject);
        return BCryptCreateHash(
                   hAlgorithm,
                   &hHash,
                   hashObject.data(),
                   cbObject,
                   nullptr,
                   0,
                   0) == 0;
    }
};
}

std::wstring Win32PlatformUtilsShared::WideFromUtf8(std::string_view strText)
{
    if (strText.empty() || strText.size() > static_cast<std::size_t>(INT_MAX))
    {
        return {};
    }

    const int cchWide = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        strText.data(),
        static_cast<int>(strText.size()),
        nullptr,
        0);
    if (cchWide <= 0)
    {
        return {};
    }

    std::wstring wszWide(static_cast<std::size_t>(cchWide), L'\0');
    if (MultiByteToWideChar(
            CP_UTF8,
            MB_ERR_INVALID_CHARS,
            strText.data(),
            static_cast<int>(strText.size()),
            wszWide.data(),
            cchWide) <= 0)
    {
        return {};
    }
    return wszWide;
}

std::string Win32PlatformUtilsShared::GetFileSha256Checksum(const std::string& strFilePath)
{
    std::ifstream input = OpenFile(strFilePath);
    if (!input)
    {
        return {};
    }

    Sha256Hash hasher;
    if (!hasher.Open())
    {
        return {};
    }

    std::array<char, 1 << 16> buffer{};
    while (true)
    {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto cbRead = input.gcount();
        if (cbRead > 0)
        {
            if (BCryptHashData(
                    hasher.hHash,
                    reinterpret_cast<PUCHAR>(buffer.data()),
                    static_cast<ULONG>(cbRead),
                    0) != 0)
            {
                return {};
            }
        }
        if (cbRead < static_cast<std::streamsize>(buffer.size()))
        {
            break;
        }
    }
    if (input.bad())
    {
        return {};
    }

    unsigned char digest[32];
    if (BCryptFinishHash(hasher.hHash, digest, sizeof(digest), 0) != 0)
    {
        return {};
    }

    static constexpr char kHex[] = "0123456789abcdef";
    std::string strChecksum(sizeof(digest) * 2, '\0');
    for (std::size_t index = 0; index < sizeof(digest); ++index)
    {
        strChecksum[index * 2] = kHex[digest[index] >> 4];
        strChecksum[index * 2 + 1] = kHex[digest[index] & 0x0f];
    }
    return strChecksum;
}

std::string Win32PlatformUtilsShared::GetDeviceName()
{
    // DNS host name shown in Windows 7 System Properties.
    DWORD cchName = 0;
    if (!GetComputerNameExW(ComputerNameDnsHostname, nullptr, &cchName) &&
        (GetLastError() != ERROR_MORE_DATA || cchName == 0))
    {
        return {};
    }

    std::wstring wszName(cchName, L'\0');
    if (!GetComputerNameExW(ComputerNameDnsHostname, wszName.data(), &cchName))
    {
        return {};
    }
    wszName.resize(cchName);

    return Utf8FromWide(wszName);
}
