using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public sealed class RecentEventLogTests
{
    [Fact]
    public void ReadsOnlyRecentCompleteLinesAndCapsLineLength()
    {
        string path = Path.Combine(Path.GetTempPath(), "scanblocker-log-" + Guid.NewGuid());
        try
        {
            File.WriteAllLines(path, ["old", "middle", new string('x', 350), "latest"]);
            var result = RecentEventLog.Read(path, maxLines: 2);
            Assert.Equal(2, result.Count);
            Assert.Equal(300, result[0].Length);
            Assert.Equal("latest", result[1]);
            var tail = RecentEventLog.Read(path, maxBytes: 15);
            Assert.Equal(new[] { "latest" }, tail);
        }
        finally { File.Delete(path); }
    }
}
