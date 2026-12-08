using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Azure;
using Azure.Security.KeyVault.Secrets;
using Xunit;

namespace AzureKeyVaultEmulator.ApiTests;

partial class SecretsApisTests
{
    [Fact]
    public async Task GetSecretVersionsWorks()
    {
        string name = Guid.NewGuid().ToString();
        await CreateSecretAsync(name);
        await CreateSecretAsync(name);

        AsyncPageable<SecretProperties> versions = client.GetPropertiesOfSecretVersionsAsync(
            name, TestContext.Current.CancellationToken);
        int count = 0;
        await foreach (SecretProperties version in versions)
        {
            Assert.Equal(name, version.Name);
            count++;
        }

        Assert.Equal(2, count);
    }

    [Fact]
    public async Task GetSecretVersionsReturnsEmptyPageForInexistentSecret()
    {
        string name = Guid.NewGuid().ToString();

        AsyncPageable<SecretProperties> versions = client.GetPropertiesOfSecretVersionsAsync(
            name, TestContext.Current.CancellationToken);
        IAsyncEnumerator<SecretProperties> enumerator = versions.GetAsyncEnumerator(
            TestContext.Current.CancellationToken);
        Assert.False(await enumerator.MoveNextAsync());
        Assert.Empty(versions.ToBlockingEnumerable(TestContext.Current.CancellationToken));
    }
}
