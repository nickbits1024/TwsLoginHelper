#include "CodeSignature.h"

#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

static const std::wstring PublisherPrefix = L"Interactive Brokers ";

static std::wstring GetWindowExePath(HWND wnd)
{
    DWORD processId = 0;
    GetWindowThreadProcessId(wnd, &processId);

    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (process == NULL) return L"";

    wchar_t path[1024];
    DWORD length = _countof(path);
    BOOL ok = QueryFullProcessImageNameW(process, 0, path, &length);
    CloseHandle(process);

    return ok ? std::wstring(path, length) : L"";
}

static std::wstring GetSignerOrganization(HANDLE stateData)
{
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(stateData);
    if (provider == NULL) return L"";

    CRYPT_PROVIDER_SGNR* signer = WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (signer == NULL) return L"";

    CRYPT_PROVIDER_CERT* cert = WTHelperGetProvCertFromChain(signer, 0);
    if (cert == NULL) return L"";

    wchar_t name[256] = {};
    CertGetNameStringW(cert->pCert, CERT_NAME_ATTR_TYPE, 0, (void*)szOID_ORGANIZATION_NAME, name, _countof(name));
    return name;
}

static bool IsSignedByInteractiveBrokers(const std::wstring& path)
{
    WINTRUST_FILE_INFO file = {};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();

    WINTRUST_DATA data = {};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);

    bool trusted = status == ERROR_SUCCESS &&
        GetSignerOrganization(data.hWVTStateData).compare(0, PublisherPrefix.size(), PublisherPrefix) == 0;

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);

    return trusted;
}

bool IsInteractiveBrokersWindow(HWND wnd, std::wstring& exePath)
{
    exePath = GetWindowExePath(wnd);
    return !exePath.empty() && IsSignedByInteractiveBrokers(exePath);
}
