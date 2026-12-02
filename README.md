# MyCA

MyCA 是面向 Windows 7 SP1 x64 及以上系统的本地证书管理器，采用英文 Win32 界面、Windows CryptoAPI 和 ESENT。运行发布包中的 `myca.exe` 即可使用。

## 文档与证书

- 每次直接运行 `myca.exe`，先在 **New Root Certificate** 输入根证书名称。点击 **Create** 后，程序生成新的根证书和私钥，随后显示主界面。点击 **Cancel** 即退出。首次保存时选择一个 `.myca` 文件。
- 双击已有 `.myca` 文件或运行 `myca.exe "C:\Certificates\My CA.myca"`，会直接打开该文档。也可以通过 **File → Open** 打开文档；迁移旧版数据时，在文件类型中选择 **Legacy MyCA Root**，打开旧目录中的 `root.mca`，再将导入的根和网站证书保存为 `.myca`。
- 上方根证书的 **Renew** 使用原名称和私钥重新自签，有效期从续期当天起十年。**Export** 将当前根证书写为 `root.crt`。已部署的客户端需要更新受信任的根证书才能使用新的有效期。
- 在 **Website Certificates** 中选择 **New**，输入名称和域名或 IP。名称允许 1–63 个 ASCII 字母、数字、连字符或下划线，忽略大小写。域名支持通配符、IPv4 和 IPv6，最多 32 个，用空格、逗号或分号分隔。
- 选中网站证书后，**Edit** 可以修改名称和域名/IP。点击 **Apply** 会用原私钥签发有效期为 30 天的新证书；更名后，导出的 `.crt` 和 `.key` 文件也使用新名称。**Edit → Undo** 可一起恢复原名称、域名和证书。
- 选中证书后，**Renew** 使用原私钥和域名重新签发，有效期从签发时起 30 天。**Export** 将当前版本写为 `<名称>.crt` 和 `<名称>.key`。根证书和网站证书共用首次选择的导出文件夹，切换文档和重启后仍会沿用。通过 **File → Export Folder...** 可更换位置。覆盖现有文件会要求确认。所有导出的证书均为 PEM，网站私钥为未加密的 PKCS#8 PEM。
- **Edit → Undo / Redo** 可以撤销或重做新建和续期。标题栏的 `*` 表示当前状态尚未保存。**File → Save** 保存当前文档，**Save As** 保存独立副本并切换到该副本。打开其他文档或退出时，可以选择 **Save**、**Discard** 或 **Cancel**。

每个 `.myca` 文件都是独立的 ESENT 数据库，保存证书、域名和密钥容器标识。编辑只影响内存中的文档，保存时才替换磁盘版本。若另一实例已保存同一文档，当前实例可使用 **Save As** 保留自己的更改。

另存为时，`root.mca` 是旧版根证书的保留文件名。打开文档或导入旧记录时，程序会核对每条网站记录中的域名和 IP 地址。如果这些名称与证书的主题备用名称（SAN）不一致，程序会拒绝打开文档。

私钥仍由创建证书的 Windows 用户密钥容器管理。根私钥不可导出。文档副本应在原计算机的同一账户下使用；仅备份 `.myca` 文件无法恢复私钥。导出的 `.key` 包含明文私钥，请妥善保存。

导出网站证书时，请选择支持 Windows 文件访问权限的目录，例如 NTFS 目录。新私钥仅允许当前用户访问，覆盖已有私钥时会保留目标文件的访问权限。如果导出中断，请使用同一账户向原目录再次导出同名证书，以恢复配对的 `.crt` 和 `.key` 文件。

## 构建和验证

Linux 下使用 MinGW-w64 交叉编译：

```sh
cmake -S . -B build-win64 -DCMAKE_TOOLCHAIN_FILE=cmake/mingw64.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-win64 --parallel
cmake --install build-win64 --prefix dist
cpack --config build-win64/CPackConfig.cmake -B dist
```

Windows 下使用 Visual Studio 和 Windows SDK：

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
python -m pip install "cryptography>=42"
python tests/integration.py build/Release/myca_selftest.exe
```

核心测试覆盖 ESENT 保存和重开、另存为、并发写入冲突、撤销与重做、续期保留私钥及导出失败回滚。Python 测试独立验证 PEM 签名、域名、有效期、私钥匹配和导出文件名。
