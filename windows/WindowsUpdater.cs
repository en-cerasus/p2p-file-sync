using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;

internal sealed record PreparedUpdate(Version Version, string StageDirectory);

internal static class WindowsUpdater
{
    private const string Repository = "en-cerasus/p2p-file-sync";
    private const string AssetName = "P2PSync-Windows.zip";
    private const long MaximumDownloadBytes = 250L * 1024 * 1024;
    private const long MaximumExtractedBytes = 500L * 1024 * 1024;
    private static readonly string[] RequiredFiles =
        ["P2PSync.exe", "p2p_sync_core.dll", "p2p-send.exe", "P2PSync.release"];
    private static readonly string UpdateRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "P2PSync", "Updates");

    internal static bool IsReleaseBuild =>
        File.Exists(Path.Combine(AppContext.BaseDirectory, "P2PSync.release"));

    internal static Version CurrentVersion =>
        Assembly.GetExecutingAssembly().GetName().Version ?? new Version(0, 0, 0);

    internal static async Task<PreparedUpdate?> CheckAndStageAsync()
    {
        if (!IsReleaseBuild)
            return null;

        using var client = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("P2PSync-Windows-Updater/0.1");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        using var releaseResponse = await client.GetAsync(
            $"https://api.github.com/repos/{Repository}/releases/latest");
        if (releaseResponse.StatusCode == HttpStatusCode.NotFound)
            return null;
        releaseResponse.EnsureSuccessStatusCode();
        using var release = JsonDocument.Parse(await releaseResponse.Content.ReadAsStreamAsync());
        var root = release.RootElement;
        if (!root.TryGetProperty("tag_name", out var tagProperty) ||
            !TryReleaseVersion(tagProperty.GetString(), out var version) ||
            root.GetProperty("draft").GetBoolean() || root.GetProperty("prerelease").GetBoolean() ||
            !IsNewer(version, CurrentVersion))
            return null;

        JsonElement? asset = null;
        foreach (var candidate in root.GetProperty("assets").EnumerateArray())
        {
            if (candidate.GetProperty("name").GetString() == AssetName)
            {
                if (asset is not null)
                    throw new InvalidDataException("更新ファイルが重複しています。");
                asset = candidate;
            }
        }
        if (asset is null)
            return null;
        var selected = asset.Value;
        var size = selected.GetProperty("size").GetInt64();
        var digest = selected.GetProperty("digest").GetString();
        var address = selected.GetProperty("browser_download_url").GetString();
        if (size is <= 0 or > MaximumDownloadBytes ||
            digest is null || !digest.StartsWith("sha256:", StringComparison.Ordinal) ||
            digest.Length != 71 || !digest[7..].All(Uri.IsHexDigit) ||
            !Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || uri.Host != "github.com" ||
            !uri.AbsolutePath.StartsWith($"/{Repository}/releases/download/", StringComparison.Ordinal) ||
            !uri.AbsolutePath.EndsWith("/" + AssetName, StringComparison.Ordinal))
            throw new InvalidDataException("更新ファイルの情報が不正です。");

        Directory.CreateDirectory(UpdateRoot);
        var cached = await FindCachedUpdate(version, digest);
        if (cached is not null)
            return cached;
        var stage = Path.Combine(UpdateRoot, "v" + version.ToString(3) + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage);
        try
        {
            var zipPath = Path.Combine(stage, "package.zip");
            using (var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead))
            {
                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength is long length && length != size)
                    throw new InvalidDataException("更新ファイルのサイズが一致しません。");
                await using var input = await response.Content.ReadAsStreamAsync();
                await using var output = new FileStream(zipPath, FileMode.CreateNew, FileAccess.Write);
                var buffer = new byte[128 * 1024];
                long copied = 0;
                int read;
                while ((read = await input.ReadAsync(buffer)) != 0)
                {
                    copied += read;
                    if (copied > MaximumDownloadBytes || copied > size)
                        throw new InvalidDataException("更新ファイルが大きすぎます。");
                    await output.WriteAsync(buffer.AsMemory(0, read));
                }
                if (copied != size)
                    throw new InvalidDataException("更新ファイルのサイズが一致しません。");
            }
            await using (var stream = File.OpenRead(zipPath))
            {
                var actual = Convert.ToHexString(await SHA256.HashDataAsync(stream));
                if (!actual.Equals(digest[7..], StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("更新ファイルのSHA-256が一致しません。");
            }
            ExtractVerifiedPackage(zipPath, stage, version);
            return new PreparedUpdate(version, stage);
        }
        catch
        {
            Directory.Delete(stage, recursive: true);
            throw;
        }
    }

    private static async Task<PreparedUpdate?> FindCachedUpdate(Version version, string digest)
    {
        foreach (var stage in Directory.EnumerateDirectories(UpdateRoot, "v" + version.ToString(3) + "-*"))
        {
            try
            {
                var package = Path.Combine(stage, "package.zip");
                await using (var stream = File.OpenRead(package))
                {
                    if (!Convert.ToHexString(await SHA256.HashDataAsync(stream))
                            .Equals(digest[7..], StringComparison.OrdinalIgnoreCase))
                        continue;
                }
                var payload = Path.Combine(stage, "payload");
                using var archive = ZipFile.OpenRead(package);
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var valid = true;
                foreach (var entry in archive.Entries)
                {
                    if (names.Count >= 64 || !AllowedPackageName(entry.FullName) || !names.Add(entry.FullName))
                    {
                        valid = false;
                        break;
                    }
                    await using var source = entry.Open();
                    await using var extracted = File.OpenRead(Path.Combine(payload, entry.FullName));
                    var sourceHash = await SHA256.HashDataAsync(source);
                    var extractedHash = await SHA256.HashDataAsync(extracted);
                    if (!CryptographicOperations.FixedTimeEquals(sourceHash, extractedHash))
                    {
                        valid = false;
                        break;
                    }
                }
                if (valid && RequiredFiles.All(names.Contains) &&
                    Directory.EnumerateFiles(payload).Count() == names.Count &&
                    File.ReadAllText(Path.Combine(payload, "P2PSync.release")).Trim() == version.ToString(3) &&
                    TryFileVersion(Path.Combine(payload, "P2PSync.exe"), out var fileVersion) &&
                    SameVersion(version, fileVersion))
                    return new PreparedUpdate(version, stage);
            }
            catch (Exception) { /* An incomplete stage is ignored; a fresh one will be downloaded. */ }
        }
        return null;
    }

    internal static void ExtractVerifiedPackage(string zipPath, string stage, Version version)
    {
        var payload = Path.Combine(stage, "payload");
        Directory.CreateDirectory(payload);
        using var archive = ZipFile.OpenRead(zipPath);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var entry in archive.Entries)
        {
            if (seen.Count >= 64 || !AllowedPackageName(entry.FullName) ||
                !seen.Add(entry.FullName) || entry.Length <= 0 ||
                entry.Length > MaximumExtractedBytes - total ||
                (entry.FullName == "P2PSync.release" && entry.Length > 32))
                throw new InvalidDataException("更新ZIPの内容が不正です。");
            total += entry.Length;
            entry.ExtractToFile(Path.Combine(payload, entry.FullName));
        }
        if (!RequiredFiles.All(seen.Contains) ||
            File.ReadAllText(Path.Combine(payload, "P2PSync.release")).Trim() != version.ToString(3) ||
            !TryFileVersion(Path.Combine(payload, "P2PSync.exe"), out var executableVersion) ||
            !SameVersion(version, executableVersion))
            throw new InvalidDataException("更新ZIPのバージョンが一致しません。");
    }

    internal static void StartApply(PreparedUpdate update)
    {
        var executable = Path.Combine(update.StageDirectory, "payload", "P2PSync.exe");
        var process = new ProcessStartInfo(executable) { UseShellExecute = false };
        process.ArgumentList.Add("--apply-update");
        process.ArgumentList.Add(update.StageDirectory);
        process.ArgumentList.Add(AppContext.BaseDirectory);
        process.ArgumentList.Add(Environment.ProcessId.ToString());
        Process.Start(process);
    }

    internal static int ApplyFromArguments(string[] args)
    {
        try
        {
            if (args.Length != 4 || !int.TryParse(args[3], out var oldPid) || oldPid <= 0)
                throw new InvalidDataException("更新引数が不正です。");
            var stage = Path.GetFullPath(args[1]);
            var install = Path.GetFullPath(args[2]);
            if (!stage.StartsWith(Path.GetFullPath(UpdateRoot) + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFullPath(Path.Combine(stage, "payload", "P2PSync.exe"))
                    .Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(Path.Combine(install, "P2PSync.release")) ||
                !File.Exists(Path.Combine(install, "P2PSync.exe")))
                throw new InvalidDataException("更新元または更新先が不正です。");

            var marker = File.ReadAllText(Path.Combine(stage, "payload", "P2PSync.release")).Trim();
            if (!TryReleaseVersion("v" + marker, out var version) ||
                !TryFileVersion(Path.Combine(stage, "payload", "P2PSync.exe"), out var fileVersion) ||
                !SameVersion(version, fileVersion) ||
                !IsNewer(version, ReadInstalledVersion(install)))
                throw new InvalidDataException("更新のバージョンが不正です。");

            try
            {
                using var oldProcess = Process.GetProcessById(oldPid);
                if (!Path.GetFullPath(oldProcess.MainModule?.FileName ?? "")
                        .Equals(Path.Combine(install, "P2PSync.exe"), StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("終了待ちのアプリが一致しません。");
                if (!oldProcess.WaitForExit(60_000))
                    throw new TimeoutException("元のアプリが終了しませんでした。");
            }
            catch (ArgumentException) { /* The old app has already exited. */ }
            ReplaceInstalledFiles(stage, install, launch: true);
            return 0;
        }
        catch (Exception error)
        {
            MessageBox.Show("自動更新に失敗しました。元の配布フォルダーと更新の退避データを確認してください。\n" +
                error.Message, "P2P Sync 更新", MessageBoxButton.OK, MessageBoxImage.Error);
            return 1;
        }
    }

    internal static void ReplaceInstalledFiles(string stage, string install, bool launch,
        Action<string>? afterReplace = null)
    {
            var files = Directory.EnumerateFiles(Path.Combine(stage, "payload"))
                .Select(Path.GetFileName).OfType<string>()
                .OrderBy(name => name == "P2PSync.release" ? 2 : name == "P2PSync.exe" ? 1 : 0)
                .ThenBy(name => name, StringComparer.Ordinal).ToArray();
            if (files.Length > 64 || !RequiredFiles.All(files.Contains) ||
                files.Any(name => !AllowedPackageName(name)))
                throw new InvalidDataException("更新ファイルの内容が不正です。");
            var backup = Path.Combine(stage, "backup");
            Directory.CreateDirectory(backup);
            var existed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in files)
            {
                var installed = Path.Combine(install, name);
                if (!File.Exists(installed))
                {
                    if (RequiredFiles.Contains(name))
                        throw new InvalidDataException("現在の配布ファイルが不足しています。");
                    continue;
                }
                existed.Add(name);
                File.Copy(installed, Path.Combine(backup, name), overwrite: false);
            }

            var replaced = new List<string>();
            try
            {
                foreach (var name in files)
                {
                    ReplaceFile(Path.Combine(stage, "payload", name), Path.Combine(install, name));
                    replaced.Add(name);
                    afterReplace?.Invoke(name);
                }
                if (launch)
                    Process.Start(new ProcessStartInfo(Path.Combine(install, "P2PSync.exe"))
                    {
                        UseShellExecute = true,
                        WorkingDirectory = install,
                    });
            }
            catch (Exception updateError)
            {
                Exception? rollbackError = null;
                foreach (var name in replaced.AsEnumerable().Reverse())
                {
                    try
                    {
                        if (existed.Contains(name))
                            ReplaceFile(Path.Combine(backup, name), Path.Combine(install, name));
                        else
                            File.Delete(Path.Combine(install, name));
                    }
                    catch (Exception error) { rollbackError ??= error; }
                }
                if (rollbackError is not null)
                    throw new AggregateException("更新と復元の両方に失敗しました。", updateError, rollbackError);
                if (launch)
                    Process.Start(new ProcessStartInfo(Path.Combine(install, "P2PSync.exe"))
                    {
                        UseShellExecute = true,
                        WorkingDirectory = install,
                    });
                throw new IOException("元の配布ファイルを復元しました。", updateError);
            }
    }

    private static void ReplaceFile(string source, string destination)
    {
        var temporary = destination + ".p2psync-new-" + Guid.NewGuid().ToString("N");
        try
        {
            File.Copy(source, temporary);
            File.Move(temporary, destination, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static Version ReadInstalledVersion(string install)
    {
        if (!TryReleaseVersion("v" + File.ReadAllText(Path.Combine(install, "P2PSync.release")).Trim(),
                out var version))
            throw new InvalidDataException("現在のバージョンが不正です。");
        if (!TryFileVersion(Path.Combine(install, "P2PSync.exe"), out var executableVersion) ||
            !SameVersion(version, executableVersion))
            throw new InvalidDataException("現在の配布ファイルのバージョンが一致しません。");
        return version;
    }

    private static bool TryFileVersion(string file, out Version version)
    {
        var text = FileVersionInfo.GetVersionInfo(file).FileVersion;
        return Version.TryParse(text, out version!);
    }

    private static bool TryReleaseVersion(string? tag, out Version version)
    {
        version = new Version(0, 0, 0);
        if (tag is null || !tag.StartsWith('v') ||
            !Version.TryParse(tag[1..], out var parsed) || parsed.Build < 0 || parsed.Revision >= 0 ||
            tag[1..] != parsed.ToString(3))
            return false;
        version = parsed;
        return true;
    }

    private static bool SameVersion(Version a, Version b) =>
        a.Major == b.Major && a.Minor == b.Minor && a.Build == b.Build;

    private static bool AllowedPackageName(string name) =>
        name.Length is > 0 and <= 120 &&
        name.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_') &&
        (RequiredFiles.Contains(name, StringComparer.Ordinal) ||
         name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase));

    private static bool IsNewer(Version a, Version b) =>
        a.Major != b.Major ? a.Major > b.Major :
        a.Minor != b.Minor ? a.Minor > b.Minor : a.Build > b.Build;
}
