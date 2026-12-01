#include "app.h"
#include "../resources/resource.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdlib.h>
#include <string.h>

static Document document;
static HINSTANCE instance;
static const WCHAR settings[] = L"Software\\MyCA";
static const WCHAR save_filter[] = L"MyCA Documents (*.myca)\0*.myca\0";
static const WCHAR open_filter[] = L"MyCA Documents (*.myca)\0*.myca\0Legacy MyCA Root (root.mca)\0root.mca\0";

static void show_error(HWND owner, const WCHAR *text)
{
    MessageBoxW(owner, text, L"MyCA", MB_OK | MB_ICONERROR);
}

static BOOL registry_text(const WCHAR *key, const WCHAR *name, const WCHAR *value)
{
    HKEY opened;
    LONG code = RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_SET_VALUE, NULL, &opened, NULL);
    if (code != ERROR_SUCCESS) return FALSE;
    code = RegSetValueExW(opened, name, 0, REG_SZ, (const BYTE *)value, (DWORD)((wcslen(value) + 1) * sizeof(WCHAR)));
    RegCloseKey(opened);
    return code == ERROR_SUCCESS;
}

static BOOL register_type(void)
{
    const WCHAR ext[] = L"Software\\Classes\\.myca";
    const WCHAR type[] = L"MyCA.Document";
    WCHAR exe[MAX_PATH], command[MAX_PATH + 12], icon[MAX_PATH + 5], previous[256];
    DWORD bytes = sizeof(previous);
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    LONG code;
    if (!n || n >= MAX_PATH) return FALSE;
    swprintf(command, MAX_PATH + 12, L"\"%ls\" \"%%1\"", exe);
    swprintf(icon, MAX_PATH + 5, L"\"%ls\",0", exe);
    if (!registry_text(L"Software\\Classes\\MyCA.Document", NULL, L"MyCA Document") ||
        !registry_text(L"Software\\Classes\\MyCA.Document\\DefaultIcon", NULL, icon) ||
        !registry_text(L"Software\\Classes\\MyCA.Document\\shell", NULL, L"open") ||
        !registry_text(L"Software\\Classes\\MyCA.Document\\shell\\open\\command", NULL, command) ||
        !registry_text(L"Software\\Classes\\.myca\\OpenWithProgids", type, L"")) return FALSE;
    code = RegGetValueW(HKEY_CURRENT_USER, ext, NULL, RRF_RT_REG_SZ, NULL, previous, &bytes);
    if ((code == ERROR_FILE_NOT_FOUND || (code == ERROR_SUCCESS && !previous[0])) && !registry_text(ext, NULL, type)) return FALSE;
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, NULL, NULL);
    return TRUE;
}

static const WCHAR *filename(const WCHAR *path)
{
    const WCHAR *slash = wcsrchr(path, L'\\');
    return slash ? slash + 1 : path;
}

static BOOL selected_name(HWND dialog, WCHAR name[NAME_CAP])
{
    HWND list = GetDlgItem(dialog, IDC_CERT_LIST);
    int row = ListView_GetNextItem(list, -1, LVNI_SELECTED);
    name[0] = 0;
    if (row >= 0) ListView_GetItemText(list, row, 0, name, NAME_CAP);
    return name[0] != 0;
}

static void update_actions(HWND dialog)
{
    WCHAR name[NAME_CAP];
    BOOL selected = selected_name(dialog, name);
    EnableWindow(GetDlgItem(dialog, IDC_EDIT_SITE), selected);
    EnableWindow(GetDlgItem(dialog, IDC_RENEW), selected);
    EnableWindow(GetDlgItem(dialog, IDC_EXPORT), selected);
    EnableMenuItem(GetMenu(dialog), IDM_REDO, document.redo ? MF_ENABLED : MF_GRAYED);
    EnableMenuItem(GetMenu(dialog), IDM_UNDO, document.undo ? MF_ENABLED : MF_GRAYED);
}

static void format_expiry(PCCERT_CONTEXT cert, WCHAR *text, size_t capacity)
{
    SYSTEMTIME utc, local;
    text[0] = 0;
    if (FileTimeToSystemTime(&cert->pCertInfo->NotAfter, &utc) &&
        SystemTimeToTzSpecificLocalTime(NULL, &utc, &local))
        swprintf(text, capacity, L"%04u-%02u-%02u %02u:%02u",
            local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute);
}

static void show_root_summary(HWND dialog)
{
    HWND name_label = GetDlgItem(dialog, IDC_ROOT_NAME);
    HWND expiry_label = GetDlgItem(dialog, IDC_ROOT_EXPIRY);
    WCHAR name[128] = L"", expiry[32], suffix[36] = L"";
    RECT left, right;
    SIZE name_size, suffix_size;
    HDC dc = GetDC(name_label);
    HGDIOBJ old_font = SelectObject(dc, (HFONT)SendMessageW(name_label, WM_GETFONT, 0, 0));
    int name_width;

    CertGetNameStringW(document.root.cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, ARRAYSIZE(name));
    format_expiry(document.root.cert, expiry, ARRAYSIZE(expiry));
    if (expiry[0]) swprintf(suffix, ARRAYSIZE(suffix), L" - %ls", expiry);
    GetTextExtentPoint32W(dc, name, (int)wcslen(name), &name_size);
    GetTextExtentPoint32W(dc, suffix, (int)wcslen(suffix), &suffix_size);
    SelectObject(dc, old_font);
    ReleaseDC(name_label, dc);

    GetWindowRect(name_label, &left);
    GetWindowRect(expiry_label, &right);
    MapWindowPoints(NULL, dialog, (POINT *)&left, 2);
    MapWindowPoints(NULL, dialog, (POINT *)&right, 2);
    name_width = min(name_size.cx, right.right - left.left - suffix_size.cx);
    MoveWindow(name_label, left.left, left.top, name_width, left.bottom - left.top, TRUE);
    MoveWindow(expiry_label, left.left + name_width, right.top,
        right.right - left.left - name_width, right.bottom - right.top, TRUE);
    SetWindowTextW(name_label, name);
    SetWindowTextW(expiry_label, suffix);
}

static void refresh(HWND dialog, const WCHAR *select)
{
    HWND list = GetDlgItem(dialog, IDC_CERT_LIST);
    WCHAR previous[NAME_CAP], title[MAX_PATH + 24];
    Profile *p;
    int row = 0;
    selected_name(dialog, previous);
    if (!select) select = previous;
    swprintf(title, MAX_PATH + 24, L"%ls%ls - MyCA", document.path[0] ? filename(document.path) : L"Untitled",
        document_dirty(&document) ? L" *" : L"");
    SetWindowTextW(dialog, title);
    show_root_summary(dialog);
    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(list);
    for (p = document.sites; p; p = p->next) {
        LVITEMW item = {0};
        WCHAR expiry[32];
        item.mask = LVIF_TEXT; item.iItem = row; item.pszText = p->name;
        ListView_InsertItem(list, &item);
        ListView_SetItemText(list, row, 1, p->domains);
        format_expiry(p->cert, expiry, ARRAYSIZE(expiry));
        ListView_SetItemText(list, row, 2, expiry);
        if (!_wcsicmp(select, p->name)) ListView_SetItemState(list, row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ++row;
    }
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(list, NULL, TRUE);
    update_actions(dialog);
}

static BOOL pick_document(HWND owner, WCHAR path[MAX_PATH], BOOL save)
{
    OPENFILENAMEW picker = {0};
    BOOL ok;
    picker.lStructSize = sizeof(picker); picker.hwndOwner = owner;
    picker.lpstrFile = path; picker.nMaxFile = MAX_PATH;
    picker.lpstrFilter = save ? save_filter : open_filter; picker.nFilterIndex = 1; picker.lpstrDefExt = L"myca";
    picker.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    ok = save ? GetSaveFileNameW(&picker) : GetOpenFileNameW(&picker);
    if (!ok && CommDlgExtendedError()) show_error(owner, L"Cannot display the file dialog.");
    return ok;
}

static BOOL save_document(HWND dialog, BOOL save_as)
{
    WCHAR path[MAX_PATH], error[ERR_CAP];
    if (!save_as && !document_dirty(&document)) return TRUE;
    wcscpy(path, document.path);
    if (save_as || !path[0]) {
        if (!path[0]) wcscpy(path, L"Untitled.myca");
        if (!pick_document(dialog, path, TRUE)) return FALSE;
    }
    if (!document_save(&document, path, error)) { show_error(dialog, error); return FALSE; }
    refresh(dialog, NULL);
    return TRUE;
}

static INT_PTR CALLBACK changes_proc(HWND dialog, UINT message, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (message == WM_COMMAND && (LOWORD(wp) == IDYES || LOWORD(wp) == IDNO || LOWORD(wp) == IDCANCEL)) {
        EndDialog(dialog, LOWORD(wp)); return TRUE;
    }
    if (message == WM_CLOSE) { EndDialog(dialog, IDCANCEL); return TRUE; }
    return FALSE;
}

static BOOL confirm_changes(HWND dialog)
{
    INT_PTR answer;
    if (!document_dirty(&document)) return TRUE;
    answer = DialogBoxW(instance, MAKEINTRESOURCEW(IDD_CHANGES), dialog, changes_proc);
    return answer == IDNO || (answer == IDYES && save_document(dialog, FALSE));
}

static void open_document(HWND dialog)
{
    Document next = {0};
    WCHAR path[MAX_PATH] = L"", error[ERR_CAP];
    if (!pick_document(dialog, path, FALSE) || !confirm_changes(dialog)) return;
    if (!document_open(&next, path, error)) { show_error(dialog, error); return; }
    document_close(&document);
    document = next;
    refresh(dialog, L"");
}

/* A single-line EDIT has no vertical alignment style. Keep its native text
   area one font line high and center that area inside the recessed frame. */
static void center_edit(HWND dialog, int edit_id, int frame_id)
{
    HWND edit = GetDlgItem(dialog, edit_id), frame = GetDlgItem(dialog, frame_id);
    HDC dc = GetDC(edit);
    HFONT font = (HFONT)SendMessageW(edit, WM_GETFONT, 0, 0);
    HGDIOBJ old = SelectObject(dc, font);
    TEXTMETRICW tm;
    RECT box;
    int inset, height;
    GetTextMetricsW(dc, &tm);
    SelectObject(dc, old);
    ReleaseDC(edit, dc);
    height = tm.tmHeight;
    GetClientRect(frame, &box);
    if ((box.bottom - height) % 2) {
        RECT outer;
        GetWindowRect(frame, &outer);
        SetWindowPos(frame, NULL, 0, 0, outer.right - outer.left, outer.bottom - outer.top + 1,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        GetClientRect(frame, &box);
    }
    MapWindowPoints(frame, dialog, (POINT *)&box, 2);
    inset = MulDiv(3, tm.tmHeight, 15);
    SetWindowPos(edit, NULL, box.left + inset, box.top + (box.bottom - box.top - height) / 2,
        box.right - box.left - 2 * inset, height, SWP_NOZORDER | SWP_NOACTIVATE);
    SendMessageW(edit, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, 0);
}

typedef struct {
    const Profile *existing;
    WCHAR name[NAME_CAP];
} WebsiteDialog;

static INT_PTR CALLBACK certificate_proc(HWND dialog, UINT message, WPARAM wp, LPARAM lp)
{
    switch (message) {
    case WM_INITDIALOG:
        SetWindowLongPtrW(dialog, DWLP_USER, lp);
        SendDlgItemMessageW(dialog, IDC_NAME, EM_SETLIMITTEXT, lp ? NAME_CAP - 1 : ROOT_NAME_CAP - 1, 0);
        center_edit(dialog, IDC_NAME, IDC_NAME_FRAME);
        if (lp) {
            WebsiteDialog *site = (WebsiteDialog *)lp;
            SendDlgItemMessageW(dialog, IDC_DOMAINS, EM_SETLIMITTEXT, DNS_CAP - 1, 0);
            center_edit(dialog, IDC_DOMAINS, IDC_DOMAINS_FRAME);
            if (site->existing) {
                SetWindowTextW(dialog, L"Edit Website Certificate");
                SetDlgItemTextW(dialog, IDC_NAME, site->existing->name);
                SetDlgItemTextW(dialog, IDC_DOMAINS, site->existing->domains);
                SetDlgItemTextW(dialog, IDOK, L"Apply");
            }
        }
        SetFocus(GetDlgItem(dialog, IDC_NAME));
        return FALSE;
    case WM_CTLCOLORSTATIC:
        if (GetDlgCtrlID((HWND)lp) == IDC_NAME_FRAME || GetDlgCtrlID((HWND)lp) == IDC_DOMAINS_FRAME)
            return (INT_PTR)GetSysColorBrush(COLOR_WINDOW);
        break;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_NAME_FRAME: SetFocus(GetDlgItem(dialog, IDC_NAME)); return TRUE;
        case IDC_DOMAINS_FRAME: SetFocus(GetDlgItem(dialog, IDC_DOMAINS)); return TRUE;
        case IDOK: {
            WebsiteDialog *site = (WebsiteDialog *)GetWindowLongPtrW(dialog, DWLP_USER);
            WCHAR error[ERR_CAP];
            HCURSOR cursor;
            BOOL ok;
            cursor = SetCursor(LoadCursorW(NULL, IDC_WAIT));
            if (site) {
                WCHAR domains[DNS_CAP];
                GetDlgItemTextW(dialog, IDC_NAME, site->name, NAME_CAP);
                GetDlgItemTextW(dialog, IDC_DOMAINS, domains, DNS_CAP);
                if (site->existing) ok = document_edit(&document, site->existing->name, site->name, domains, error);
                else ok = document_issue(&document, site->name, domains, error);
            } else {
                WCHAR name[ROOT_NAME_CAP];
                GetDlgItemTextW(dialog, IDC_NAME, name, ROOT_NAME_CAP);
                ok = document_new(&document, name, error);
            }
            SetCursor(cursor);
            if (ok) EndDialog(dialog, IDOK);
            else {
                show_error(dialog, error);
                if (!site) SetFocus(GetDlgItem(dialog, IDC_NAME));
            }
            return TRUE;
        }
        case IDCANCEL: EndDialog(dialog, IDCANCEL); return TRUE;
        }
        break;
    case WM_CLOSE: EndDialog(dialog, IDCANCEL); return TRUE;
    }
    return FALSE;
}

static int CALLBACK folder_picker_proc(HWND picker, UINT message, LPARAM lp, LPARAM initial)
{
    (void)lp;
    if (message == BFFM_INITIALIZED && initial)
        SendMessageW(picker, BFFM_SETSELECTIONW, TRUE, initial);
    return 0;
}

static BOOL get_export_folder(HWND dialog, BOOL change, WCHAR folder[MAX_PATH])
{
    BROWSEINFOW browse = {0};
    PIDLIST_ABSOLUTE id;
    DWORD bytes = MAX_PATH * sizeof(WCHAR);
    DWORD attributes = INVALID_FILE_ATTRIBUTES;
    if (RegGetValueW(HKEY_CURRENT_USER, settings, L"ExportFolder", RRF_RT_REG_SZ, NULL, folder, &bytes) == ERROR_SUCCESS)
        attributes = GetFileAttributesW(folder);
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        if (!change) return TRUE;
        browse.lParam = (LPARAM)folder;
    }
    browse.hwndOwner = dialog;
    browse.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    browse.lpszTitle = L"Choose the folder for certificate exports.";
    browse.lpfn = folder_picker_proc;
    id = SHBrowseForFolderW(&browse);
    if (!id) return FALSE;
    if (!SHGetPathFromIDListW(id, folder)) { CoTaskMemFree(id); show_error(dialog, L"Select a file system folder."); return FALSE; }
    CoTaskMemFree(id);
    if (!registry_text(settings, L"ExportFolder", folder)) show_error(dialog, L"Windows could not remember this export folder.");
    return TRUE;
}

static void export_certificate(HWND dialog, const Profile *p)
{
    WCHAR folder[MAX_PATH], crt[MAX_PATH], key[MAX_PATH], error[ERR_CAP];
    BOOL replace;
    if (!get_export_folder(dialog, FALSE, folder)) return;
    if (!export_paths(p, folder, crt, key, error)) { show_error(dialog, error); return; }
    replace = GetFileAttributesW(crt) != INVALID_FILE_ATTRIBUTES || (key[0] && GetFileAttributesW(key) != INVALID_FILE_ATTRIBUTES);
    if (replace) {
        WCHAR prompt[2 * MAX_PATH + 64];
        swprintf(prompt, 2 * MAX_PATH + 64, L"Replace the existing export?\n\n%ls%ls%ls", crt, key[0] ? L"\n" : L"", key);
        if (MessageBoxW(dialog, prompt, L"Confirm Export", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES) return;
    }
    if (!export_pem(p, folder, replace, error)) show_error(dialog, error);
}

static INT_PTR CALLBACK main_proc(HWND dialog, UINT message, WPARAM wp, LPARAM lp)
{
    WCHAR name[NAME_CAP], error[ERR_CAP];
    switch (message) {
    case WM_INITDIALOG: {
        HWND list = GetDlgItem(dialog, IDC_CERT_LIST);
        WCHAR *headers[] = { L"Name", L"Domains / IPs", L"Expires (local)" };
        int parts[] = { 22, 48, 29 }, i;
        RECT rect;
        LVCOLUMNW col = {0};
        SendMessageW(dialog, WM_SETICON, ICON_SMALL, (LPARAM)LoadImageW(instance, MAKEINTRESOURCEW(IDI_MYCA),
            IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
        SendMessageW(dialog, WM_SETICON, ICON_BIG, (LPARAM)LoadImageW(instance, MAKEINTRESOURCEW(IDI_MYCA),
            IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_SHARED));
        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        GetClientRect(list, &rect);
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        for (i = 0; i < 3; ++i) {
            col.pszText = headers[i]; col.cx = MulDiv(rect.right, parts[i], 100);
            ListView_InsertColumn(list, i, &col);
        }
        refresh(dialog, NULL);
        return TRUE;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDM_OPEN: open_document(dialog); break;
        case IDM_SAVE: save_document(dialog, FALSE); break;
        case IDM_SAVE_AS: save_document(dialog, TRUE); break;
        case IDM_EXPORT_FOLDER: {
            WCHAR folder[MAX_PATH];
            get_export_folder(dialog, TRUE, folder);
            break;
        }
        case IDM_EXIT: case IDCANCEL: SendMessageW(dialog, WM_CLOSE, 0, 0); break;
        case IDM_REDO:
        case IDM_UNDO: {
            Profile *selected = selected_name(dialog, name) ? document_find(&document, name) : NULL;
            BOOL changed = LOWORD(wp) == IDM_UNDO ? document_undo(&document) : document_redo(&document);
            if (changed) refresh(dialog, selected ? selected->name : NULL);
            break;
        }
        case IDM_ABOUT: MessageBoxW(dialog, L"MyCA 1.0\nLocal certificate authority and website certificate manager.", L"About MyCA", MB_OK); break;
        case IDC_ISSUE:
        case IDC_EDIT_SITE: {
            WebsiteDialog site = {0};
            if (LOWORD(wp) == IDC_EDIT_SITE) {
                if (!selected_name(dialog, name)) break;
                site.existing = document_find(&document, name);
                if (!site.existing) break;
            }
            if (DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_NEW), dialog, certificate_proc, (LPARAM)&site) == IDOK)
                refresh(dialog, site.name);
            break;
        }
        case IDC_RENEW:
            if (selected_name(dialog, name)) {
                if (document_renew(&document, name, error)) refresh(dialog, name); else show_error(dialog, error);
            }
            break;
        case IDC_RENEW_ROOT:
            if (document_renew_root(&document, error)) refresh(dialog, NULL); else show_error(dialog, error);
            break;
        case IDC_EXPORT_ROOT: export_certificate(dialog, &document.root); break;
        case IDC_EXPORT:
            if (selected_name(dialog, name)) export_certificate(dialog, document_find(&document, name));
            break;
        default: return FALSE;
        }
        return TRUE;
    case WM_NOTIFY:
        if (((NMHDR *)lp)->idFrom == IDC_CERT_LIST && ((NMHDR *)lp)->code == LVN_ITEMCHANGED) update_actions(dialog);
        break;
    case WM_CLOSE:
        if (confirm_changes(dialog)) DestroyWindow(dialog);
        return TRUE;
    case WM_QUERYENDSESSION:
        SetWindowLongPtrW(dialog, DWLP_MSGRESULT, confirm_changes(dialog));
        return TRUE;
    case WM_ENDSESSION:
        if (wp) DestroyWindow(dialog);
        return TRUE;
    case WM_DESTROY:
        PostQuitMessage(0);
        return TRUE;
    }
    return FALSE;
}

int WINAPI wWinMain(HINSTANCE app, HINSTANCE previous, PWSTR command_line, int show)
{
    INITCOMMONCONTROLSEX controls = {sizeof(controls), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
    WCHAR error[ERR_CAP];
    WSADATA sockets;
    HWND dialog;
    HACCEL keys;
    MSG msg;
    int argc, result = 1;
    WCHAR **argv;
    (void)previous; (void)command_line;
    instance = app;
    SetThreadUILanguage(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US));
    if (WSAStartup(MAKEWORD(2, 2), &sockets)) { show_error(NULL, L"Cannot initialize Windows networking."); return 1; }
    if (FAILED(OleInitialize(NULL))) { show_error(NULL, L"Cannot initialize the Windows shell."); WSACleanup(); return 1; }
    InitCommonControlsEx(&controls);
    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv || argc > 2) { show_error(NULL, L"Usage: myca.exe [document.myca]"); goto done; }
    if (argc == 2) {
        if (!document_open(&document, argv[1], error)) { show_error(NULL, error); goto done; }
    } else {
        INT_PTR answer = DialogBoxW(app, MAKEINTRESOURCEW(IDD_NEW_ROOT), NULL, certificate_proc);
        if (answer == -1) { win_fail(error, L"Cannot display the root certificate dialog."); show_error(NULL, error); goto done; }
        if (answer != IDOK) { result = 0; goto done; }
    }
    if (!register_type()) show_error(NULL, L"Could not register the .myca file association for this user.");
    dialog = CreateDialogW(app, MAKEINTRESOURCEW(IDD_MAIN), NULL, main_proc);
    if (!dialog) { win_fail(error, L"Cannot create the main window."); show_error(NULL, error); goto done; }
    keys = LoadAcceleratorsW(app, MAKEINTRESOURCEW(IDR_KEYS));
    ShowWindow(dialog, show);
    while ((result = (int)GetMessageW(&msg, NULL, 0, 0)) > 0) {
        if (!TranslateAcceleratorW(dialog, keys, &msg) && !IsDialogMessageW(dialog, &msg)) {
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
    }
    result = result < 0 ? 1 : 0;
done:
    if (argv) LocalFree(argv);
    document_close(&document);
    OleUninitialize(); WSACleanup();
    return result;
}
