using System;
using System.IO;
using System.IO.Compression;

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
