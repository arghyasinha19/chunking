using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

public static class FileChunker
{
    public static void ChunkFile(string sourceFilePath, string outputDirectory, long chunkSizeBytes = 400L * 1024 * 1024)
    {
        if (!File.Exists(sourceFilePath))
            throw new FileNotFoundException("Source file not found.", sourceFilePath);

        Directory.CreateDirectory(outputDirectory);

        // Compute checksum before chunking and write it to output directory
        string checksum = ComputeSha256Hex(sourceFilePath);
        string checksumFilePath = Path.Combine(outputDirectory, $"{Path.GetFileName(sourceFilePath)}.sha256");

        try
        {
            if (File.Exists(checksumFilePath))
            {
                File.SetAttributes(checksumFilePath, FileAttributes.Normal);
                File.Delete(checksumFilePath);
            }

            File.WriteAllText(checksumFilePath, $"{checksum}  {Path.GetFileName(sourceFilePath)}");
        }
        catch (UnauthorizedAccessException uax)
        {
            throw new UnauthorizedAccessException($"Access denied writing checksum file '{checksumFilePath}'. Check permissions and antivirus/locking processes.", uax);
        }

        // Open source stream with share read and SequentialScan to reduce locking/contention
        using var sourceStream = new FileStream(sourceFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096, FileOptions.SequentialScan);
        long totalSize = sourceStream.Length;
        int chunkIndex = 0;

        byte[] buffer = new byte[1024 * 1024]; // 1 MB buffer for streaming
        while (sourceStream.Position < totalSize)
        {
            string chunkFilePath = Path.Combine(outputDirectory,
                $"{Path.GetFileName(sourceFilePath)}.part{chunkIndex:D4}");

            try
            {
                // If a chunk file already exists and is read-only, normalize attrs then overwrite
                if (File.Exists(chunkFilePath))
                {
                    File.SetAttributes(chunkFilePath, FileAttributes.Normal);
                    File.Delete(chunkFilePath);
                }

                using var chunkStream = new FileStream(chunkFilePath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 4096, FileOptions.SequentialScan);

                long bytesWritten = 0;
                while (bytesWritten < chunkSizeBytes && sourceStream.Position < totalSize)
                {
                    int bytesToRead = (int)Math.Min(buffer.Length, chunkSizeBytes - bytesWritten);
                    int read = sourceStream.Read(buffer, 0, bytesToRead);
                    if (read == 0) break;

                    chunkStream.Write(buffer, 0, read);
                    bytesWritten += read;
                }
            }
            catch (UnauthorizedAccessException uax)
            {
                throw new UnauthorizedAccessException($"Access denied writing chunk file '{chunkFilePath}'. Verify directory permissions and that no other process is locking the file.", uax);
            }

            Console.WriteLine($"Created chunk {chunkIndex} ({(sourceStream.Position == 0 ? 0 : Math.Min(chunkSizeBytes, sourceStream.Position) / (1024 * 1024))} MB)");
            chunkIndex++;
        }

        Console.WriteLine($"Wrote checksum: {checksumFilePath}");
    }

    public static string ComputeSha256Hex(string filePath)
    {
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 81920, FileOptions.SequentialScan);
        using var sha = SHA256.Create();
        byte[] hash = sha.ComputeHash(stream);
        return BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
    }

    public static bool ReassembleAndValidate(string partsDirectory, string checksumFilePath = null, string outputFilePath = null)
    {
        if (string.IsNullOrEmpty(partsDirectory))
            throw new ArgumentException("partsDirectory must be provided", nameof(partsDirectory));

        if (!Directory.Exists(partsDirectory))
            throw new DirectoryNotFoundException(partsDirectory);

        if (string.IsNullOrEmpty(checksumFilePath))
        {
            var shaFiles = Directory.GetFiles(partsDirectory, "*.sha256");
            if (shaFiles.Length == 0)
                throw new FileNotFoundException("No checksum (.sha256) file found in parts directory.", partsDirectory);

            checksumFilePath = shaFiles[0];
        }

        string checksumContent = File.ReadAllText(checksumFilePath).Trim();
        if (string.IsNullOrEmpty(checksumContent))
            throw new InvalidDataException("Checksum file is empty.");

        string[] tokens = checksumContent.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 1)
            throw new InvalidDataException("Checksum file format invalid.");

        string expectedHash = tokens[0];
        string originalFileName = tokens.Length >= 2 ? tokens[1] : null;
        if (string.IsNullOrEmpty(originalFileName) && string.IsNullOrEmpty(outputFilePath))
            throw new InvalidDataException("Cannot determine original filename; provide outputFilePath.");

        if (string.IsNullOrEmpty(outputFilePath))
            outputFilePath = Path.Combine(partsDirectory, originalFileName);

        string searchPattern = originalFileName != null ? $"{originalFileName}.part*" : "*.part*";
        var partFiles = Directory.GetFiles(partsDirectory, searchPattern)
                                 .OrderBy(n => n, StringComparer.Ordinal)
                                 .ToArray();

        if (partFiles.Length == 0)
            throw new FileNotFoundException("No chunk (.part) files found.", partsDirectory);

        try
        {
            if (File.Exists(outputFilePath))
            {
                File.SetAttributes(outputFilePath, FileAttributes.Normal);
                File.Delete(outputFilePath);
            }

            using (var output = new FileStream(outputFilePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 81920, FileOptions.SequentialScan))
            {
                byte[] buffer = new byte[1024 * 1024];
                foreach (var part in partFiles)
                {
                    using var partStream = new FileStream(part, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 81920, FileOptions.SequentialScan);
                    int read;
                    while ((read = partStream.Read(buffer, 0, buffer.Length)) > 0)
                        output.Write(buffer, 0, read);
                }
            }
        }
        catch (UnauthorizedAccessException uax)
        {
            throw new UnauthorizedAccessException($"Access denied when creating reassembled output '{outputFilePath}'. Check permissions, file locks, or antivirus.", uax);
        }

        string actualHash = ComputeSha256Hex(outputFilePath);
        bool match = string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase);

        Console.WriteLine(match
            ? $"Reassembled file checksum matches: {actualHash}"
            : $"Checksum mismatch. Expected: {expectedHash}, Actual: {actualHash}");

        return match;
    }
}
