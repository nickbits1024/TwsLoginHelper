#pragma once

#include <windows.h>
#include <string>

/// <summary>
/// True if the window belongs to an executable with a valid Authenticode signature from Interactive
/// Brokers. Any process can create a window that looks like the TWS login window, so this must pass
/// before credentials are typed into it.
/// </summary>
/// <param name="exePath">Receives the path of the executable, or an empty string if unknown.</param>
bool IsInteractiveBrokersWindow(HWND wnd, std::wstring& exePath);
