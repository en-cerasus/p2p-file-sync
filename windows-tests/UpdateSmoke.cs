using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;

if (args.Length != 1) throw new ArgumentException("Expected the release ZIP path.");
Version version;
using (var archive = ZipFile.OpenRead(args[0]))
using (var reader = new StreamReader(archive.GetEntry("P2PSync.release")?.Open() ??
    throw new InvalidDataException("Release marker is missing.")))
    version = Version.Parse(reader.ReadToEnd().Trim());
var temporary = Path.Combine(Path.GetTempPath(), "p2psync-update-check-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(temporary);
try
{
    var valid = Path.Combine(temporary, "valid");
    WindowsUpdater.ExtractVerifiedPackage(args[0], valid, version);
    foreach (var name in new[] { "P2PSync.exe", "p2p_sync_core.dll", "p2p-send.exe", "P2PSync.release" })
        if (!File.Exists(Path.Combine(valid, "payload", name)))
            throw new Exception("A release file was not extracted: " + name);

    var install = Path.Combine(temporary, "installed");
    Directory.CreateDirectory(install);
    foreach (var file in Directory.EnumerateFiles(Path.Combine(valid, "payload")))
        File.Copy(file, Path.Combine(install, Path.GetFileName(file)));
    File.WriteAllText(Path.Combine(install, "P2PSync.exe"), "previous executable");
    File.WriteAllText(Path.Combine(install, "P2PSync.release"), "0.0.1");
    File.WriteAllText(Path.Combine(install, "user-file.txt"), "preserve");
    WindowsUpdater.ReplaceInstalledFiles(valid, install, launch: false);
    foreach (var file in Directory.EnumerateFiles(Path.Combine(valid, "payload")))
    {
        var installed = Path.Combine(install, Path.GetFileName(file));
        using var source = File.OpenRead(file);
        using var destination = File.OpenRead(installed);
        if (!SHA256.HashData(source).AsSpan().SequenceEqual(SHA256.HashData(destination)))
            throw new Exception("An installed file differs from the release ZIP: " + installed);
    }
    if (File.ReadAllText(Path.Combine(install, "user-file.txt")) != "preserve" ||
        File.ReadAllText(Path.Combine(valid, "backup", "P2PSync.exe")) != "previous executable")
        throw new Exception("The previous program or unrelated data was not preserved.");

    var rollbackStage = Path.Combine(temporary, "rollback-stage");
    WindowsUpdater.ExtractVerifiedPackage(args[0], rollbackStage, version);
    var firstFile = Directory.EnumerateFiles(Path.Combine(rollbackStage, "payload"))
        .Select(Path.GetFileName).Where(name => name is not "P2PSync.exe" and not "P2PSync.release")
        .OrderBy(name => name, StringComparer.Ordinal).First() ?? throw new Exception("No library to replace.");
    File.WriteAllText(Path.Combine(install, firstFile), "previous library");
    try
    {
        WindowsUpdater.ReplaceInstalledFiles(rollbackStage, install, launch: false,
            afterReplace: _ => throw new IOException("simulated replacement failure"));
        throw new Exception("A simulated replacement failure was accepted.");
    }
    catch (IOException error) when (error.Message == "元の配布ファイルを復元しました。") { }
    if (File.ReadAllText(Path.Combine(install, firstFile)) != "previous library" ||
        File.ReadAllText(Path.Combine(install, "user-file.txt")) != "preserve")
        throw new Exception("A failed update did not restore the previous files.");

    var malicious = Path.Combine(temporary, "malicious.zip");
    using (var output = ZipFile.Open(malicious, ZipArchiveMode.Create))
    using (var original = ZipFile.OpenRead(args[0]))
    {
        foreach (var entry in original.Entries)
        {
            var copy = output.CreateEntry(entry.FullName);
            using var source = entry.Open();
            using var destination = copy.Open();
            source.CopyTo(destination);
        }
        using var attack = new StreamWriter(output.CreateEntry("../outside.txt").Open());
        attack.Write("must not escape");
    }
    try
    {
        WindowsUpdater.ExtractVerifiedPackage(malicious, Path.Combine(temporary, "rejected"), version);
        throw new Exception("A ZIP with an extra path was accepted.");
    }
    catch (InvalidDataException) { }
    if (File.Exists(Path.Combine(temporary, "outside.txt")))
        throw new Exception("A ZIP entry escaped the staging directory.");

    try
    {
        WindowsUpdater.ExtractVerifiedPackage(args[0], Path.Combine(temporary, "wrong-version"),
            new Version(version.Major, version.Minor, version.Build + 1));
        throw new Exception("A mismatched version was accepted.");
    }
    catch (InvalidDataException) { }
    Console.WriteLine("Windows updater package checks passed.");
}
finally
{
    Directory.Delete(temporary, recursive: true);
}
