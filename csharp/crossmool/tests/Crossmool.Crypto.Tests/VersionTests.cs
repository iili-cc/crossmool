using System.Reflection;
using Crossmool.Crypto;
using Xunit;

namespace Crossmool.Crypto.Tests
{
    /// <summary>
    /// 版本一致性：库程序集自报版本必须与发布版本对齐。
    ///
    /// 版本号唯一来源是仓库根 <c>VERSION</c>（1.9.0），由 <c>testcase/check-version.mjs</c> 校验
    /// csproj 与两份 ReadMe；这里再从**运行时程序集**侧兜一次底——只改文档不改 csproj（或反之）
    /// 都会被这套双向断言拦住。<see cref="ExpectedReleaseVersion"/> 的字面量与 <c>VERSION</c>
    /// 相同，因此也落在 check-version 的 release-literal sweep 覆盖范围内。
    /// </summary>
    public class VersionTests
    {
        private const string ExpectedReleaseVersion = "1.10.0";

        [Fact]
        public void InformationalVersion_MatchesReleaseVersion()
        {
            // <Version> 1.10.0 → AssemblyInformationalVersion "1.10.0"（带源码信息时形如 "1.10.0+<sha>"）
            var informational = typeof(SM4Util).Assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;

            Assert.NotNull(informational);
            Assert.Equal(ExpectedReleaseVersion, informational!.Split('+')[0]);
        }

        [Fact]
        public void AssemblyVersion_MatchesReleaseVersion()
        {
            var version = typeof(SM4Util).Assembly.GetName().Version;

            Assert.NotNull(version);
            Assert.Equal(ExpectedReleaseVersion, $"{version!.Major}.{version.Minor}.{version.Build}");
        }
    }
}