using System.Text;

namespace ScanBlocker.Service;

public static class RecentEventLog
{
    public static IReadOnlyList<string> Read(string path, int maxBytes = 262144, int maxLines = 200)
    {
        if (maxBytes < 1 || maxLines < 1) throw new ArgumentOutOfRangeException();
        if (!File.Exists(path)) return [];
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        bool truncated = file.Length > maxBytes;
        if (truncated) file.Seek(-maxBytes, SeekOrigin.End);
        using var reader = new StreamReader(file, Encoding.UTF8, true);
        if (truncated) reader.ReadLine();
        var lines = new Queue<string>();
        while (reader.ReadLine() is { } line)
        {
            if (line.Length > 0) lines.Enqueue(line.Length > 300 ? line[..300] : line);
            if (lines.Count > maxLines) lines.Dequeue();
        }
        return lines.ToArray();
    }
}
