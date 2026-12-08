using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Azure;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Microsoft.AspNetCore.WebUtilities;
using Xunit;

namespace AzureKeyVaultEmulator.ApiTests;

partial class KeysApisTests
{
    [Fact]
    public Task EncryptDecryptWorks_Rsa15()
    {
        return EncryptDecryptWorks("rsa15",
                                   EncryptParameters.Rsa15Parameters,
                                   DecryptParameters.Rsa15Parameters);
    }

    [Fact]
    public Task EncryptDecryptWorks_RsaOaep()
    {
        return EncryptDecryptWorks("rsa-oaep",
                                   EncryptParameters.RsaOaepParameters,
                                   DecryptParameters.RsaOaepParameters);
    }

    [Fact]
    public Task EncryptDecryptWorks_RsaOaep256()
    {
        return EncryptDecryptWorks("rsa-oaep-256",
                                   EncryptParameters.RsaOaep256Parameters,
                                   DecryptParameters.RsaOaep256Parameters);
    }

    [Fact]
    public async Task EncryptDecryptFailsForMissingKey()
    {
        string name = Guid.NewGuid().ToString();
        string version = Guid.NewGuid().ToString("N");
        string value = Guid.NewGuid().ToString();
        byte[] rawValue = Encoding.UTF8.GetBytes(value);
        CryptographyClient cryptoClient = CreateCryptoClient(
            new Uri($"https://localhost.vault.azure.net/keys/{name}/{version}"));

        RequestFailedException ex;
        ex = await Assert.ThrowsAsync<RequestFailedException>(
            () => cryptoClient.EncryptAsync(
                EncryptParameters.Rsa15Parameters(rawValue),
                TestContext.Current.CancellationToken));
        Assert.Equal(404, ex.Status);

        ex = await Assert.ThrowsAsync<RequestFailedException>(
            () => cryptoClient.DecryptAsync(
                DecryptParameters.Rsa15Parameters(rawValue),
                TestContext.Current.CancellationToken));
        Assert.Equal(404, ex.Status);
    }

    [Fact]
    public async Task EncryptForMissingKeyOnEndpointsDirectlyResultIn404()
    {
        string name = Guid.NewGuid().ToString();
        string version = Guid.NewGuid().ToString("N");
        byte[] rawValue = Encoding.UTF8.GetBytes(Guid.NewGuid().ToString());

        HttpRequestMessage req = new(HttpMethod.Post, $"keys/{name}/{version}/encrypt?api-version=7.4")
        {
            Content = JsonContent.Create(new
            {
                alg = "RSA1_5",
                value = WebEncoders.Base64UrlEncode(rawValue),
            }),
        };
        req.Headers.Authorization = new("Bearer", LocalTokenCredential.Token);
        HttpResponseMessage resp = await httpClient.SendAsync(
            req, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    [Fact]
    public async Task DecryptForMissingKeyOnEndpointsDirectlyResultIn404()
    {
        string name = Guid.NewGuid().ToString();
        string version = Guid.NewGuid().ToString("N");
        byte[] rawValue = Encoding.UTF8.GetBytes(Guid.NewGuid().ToString());

        HttpRequestMessage req = new(HttpMethod.Post, $"keys/{name}/{version}/decrypt?api-version=7.4")
        {
            Content = JsonContent.Create(new
            {
                alg = "RSA1_5",
                value = WebEncoders.Base64UrlEncode(rawValue),
            }),
        };
        req.Headers.Authorization = new("Bearer", LocalTokenCredential.Token);
        HttpResponseMessage resp = await httpClient.SendAsync(
            req, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    [Fact]
    public Task WrapUnwrapWorks_Rsa15()
    {
        return WrapUnwrapWorks(KeyWrapAlgorithm.Rsa15);
    }

    [Fact]
    public Task WrapUnwrapWorks_RsaOaep()
    {
        return WrapUnwrapWorks(KeyWrapAlgorithm.RsaOaep);
    }

    [Fact]
    public Task WrapUnwrapWorks_RsaOaep256()
    {
        return WrapUnwrapWorks(KeyWrapAlgorithm.RsaOaep256);
    }

    [Theory]
    [InlineData("ES256")]
    [InlineData("ES384")]
    [InlineData("ES512")]
    public async Task SignVerifyWorksForEllipticCurveKey(string algName)
    {
        string name = $"sign-verify-ec-{algName}-{Guid.NewGuid()}";
        string dataToSign = $"data-to-sign-with-ec-{algName}";
        byte[] data = Encoding.UTF8.GetBytes(dataToSign);
        SignatureAlgorithm alg = new(algName);
        KeyVaultKey key = await CreateEcKeyAsync(name);
        CryptographyClient cryptoClient = CreateCryptoClient(key);

        SignResult signRes = await cryptoClient.SignDataAsync(
            alg, data, TestContext.Current.CancellationToken);
        Assert.Equal(key.Key.Id, signRes.KeyId);

        VerifyResult verifyRes = await cryptoClient.VerifyDataAsync(
            alg, data, signRes.Signature, TestContext.Current.CancellationToken);
        Assert.True(verifyRes.IsValid);
    }

    [Fact]
    public async Task SignVerifyWorksForSecp256k1Key()
    {
        string name = $"sign-verify-ec-ES256K-{Guid.NewGuid()}";
        string dataToSign = "data-to-sign-with-ec-ES256K";
        byte[] data = Encoding.UTF8.GetBytes(dataToSign);
        SignatureAlgorithm alg = new("ES256K");
        CreateEcKeyOptions options = new(name) { CurveName = KeyCurveName.P256K, Enabled = true };
        KeyVaultKey key = (await client.CreateEcKeyAsync(
            options,
            TestContext.Current.CancellationToken)).Value;
        CryptographyClient cryptoClient = CreateCryptoClient(key);

        SignResult signRes = await cryptoClient.SignDataAsync(
            alg, data, TestContext.Current.CancellationToken);
        Assert.Equal(key.Key.Id, signRes.KeyId);

        VerifyResult verifyRes = await cryptoClient.VerifyDataAsync(
            alg, data, signRes.Signature, TestContext.Current.CancellationToken);
        Assert.True(verifyRes.IsValid);
    }

    [Fact]
    public async Task SignVerifyWorksForSecp256k1KeyUsingPreHashedDigest()
    {
        // Azure Key Vault's Sign REST operation "[c]reates a signature from a digest using the
        // specified key" (https://learn.microsoft.com/en-us/rest/api/keyvault/keys/sign/sign):
        // KeySignParameters.value/KeyVerifyParameters.digest are base64url-encoded digests the
        // caller already computed; Alg only records which hash algorithm produced them. The
        // server must sign/verify those bytes as-is, never hash them again.
        // CryptographyClient.SignAsync/VerifyAsync (as opposed to SignDataAsync/VerifyDataAsync,
        // which hash client-side before calling the same endpoint) exercise this raw-digest
        // contract directly, matching Azure Key Vault clients that pre-hash their own payloads
        // (e.g. Ethereum keccak256 signers) against the service.
        string name = $"sign-verify-ec-ES256K-prehashed-{Guid.NewGuid()}";
        byte[] data = Encoding.UTF8.GetBytes("data-to-sign-with-ec-ES256K-prehashed");
        byte[] digest = SHA256.HashData(data);
        SignatureAlgorithm alg = new("ES256K");
        CreateEcKeyOptions options = new(name) { CurveName = KeyCurveName.P256K, Enabled = true };
        KeyVaultKey key = (await client.CreateEcKeyAsync(
            options,
            TestContext.Current.CancellationToken)).Value;
        CryptographyClient cryptoClient = CreateCryptoClient(key);

        SignResult signRes = await cryptoClient.SignAsync(
            alg, digest, TestContext.Current.CancellationToken);
        Assert.Equal(key.Key.Id, signRes.KeyId);

        VerifyResult verifyRes = await cryptoClient.VerifyAsync(
            alg, digest, signRes.Signature, TestContext.Current.CancellationToken);
        Assert.True(verifyRes.IsValid);
    }

    [Fact]
    public async Task SignVerifyWorksForRsaKeyUsingPreHashedDigest()
    {
        // See SignVerifyWorksForSecp256k1KeyUsingPreHashedDigest: Sign/Verify must not hash
        // Value/Digest a second time.
        string name = $"sign-verify-rsa-RS256-prehashed-{Guid.NewGuid()}";
        byte[] data = Encoding.UTF8.GetBytes("data-to-sign-with-rsa-RS256-prehashed");
        byte[] digest = SHA256.HashData(data);
        SignatureAlgorithm alg = new("RS256");
        KeyVaultKey key = await CreateRsaKeyAsync(name);
        CryptographyClient cryptoClient = CreateCryptoClient(key);

        SignResult signRes = await cryptoClient.SignAsync(
            alg, digest, TestContext.Current.CancellationToken);
        Assert.Equal(key.Key.Id, signRes.KeyId);

        VerifyResult verifyRes = await cryptoClient.VerifyAsync(
            alg, digest, signRes.Signature, TestContext.Current.CancellationToken);
        Assert.True(verifyRes.IsValid);
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    [InlineData("PS256")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    public async Task SignVerifyWorksForRsaKey(string algName)
    {
        string name = $"sign-verify-rsa-{algName}-{Guid.NewGuid()}";
        string dataToSign = $"data-to-sign-with-rsa-{algName}";
        byte[] data = Encoding.UTF8.GetBytes(dataToSign);
        SignatureAlgorithm alg = new(algName);
        KeyVaultKey key = await CreateRsaKeyAsync(name);
        CryptographyClient cryptoClient = CreateCryptoClient(key);

        SignResult signRes = await cryptoClient.SignDataAsync(
            alg, data, TestContext.Current.CancellationToken);
        Assert.Equal(key.Key.Id, signRes.KeyId);

        VerifyResult verifyRes = await cryptoClient.VerifyDataAsync(
            alg, data, signRes.Signature, TestContext.Current.CancellationToken);
        Assert.True(verifyRes.IsValid);
    }

    [Fact]
    public async Task SignForMissingKeyOnEndpointsDirectlyResultIn404()
    {
        string name = Guid.NewGuid().ToString();
        string version = Guid.NewGuid().ToString("N");
        byte[] rawValue = Encoding.UTF8.GetBytes(Guid.NewGuid().ToString());

        HttpRequestMessage req = new(HttpMethod.Post, $"keys/{name}/{version}/sign?api-version=7.4")
        {
            Content = JsonContent.Create(new
            {
                alg = "RS512",
                value = WebEncoders.Base64UrlEncode(rawValue),
            }),
        };
        req.Headers.Authorization = new("Bearer", LocalTokenCredential.Token);
        HttpResponseMessage resp = await httpClient.SendAsync(
            req, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    [Fact]
    public async Task VerifyForMissingKeyOnEndpointsDirectlyResultIn404()
    {
        string name = Guid.NewGuid().ToString();
        string version = Guid.NewGuid().ToString("N");
        byte[] rawValue = Encoding.UTF8.GetBytes(Guid.NewGuid().ToString());

        HttpRequestMessage req = new(HttpMethod.Post, $"keys/{name}/{version}/verify?api-version=7.4")
        {
            Content = JsonContent.Create(new
            {
                alg = "RS512",
                value = WebEncoders.Base64UrlEncode(rawValue),
                digest = WebEncoders.Base64UrlEncode(rawValue),
            }),
        };
        req.Headers.Authorization = new("Bearer", LocalTokenCredential.Token);
        HttpResponseMessage resp = await httpClient.SendAsync(
            req, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    private async Task EncryptDecryptWorks(
        string alg,
        Func<byte[], EncryptParameters> createEncryptParams,
        Func<byte[], DecryptParameters> createDecryptParams)
    {
        string name = $"encrypt-decrypt-{alg}-{Guid.NewGuid()}";
        string value = $"value for encrypt-decrypt-{alg}-{Guid.NewGuid()}";
        byte[] rawValue = Encoding.UTF8.GetBytes(value);
        KeyVaultKey key = await CreateRsaKeyAsync(name);
        CryptographyClient cryptoClient = CreateCryptoClient(key);

        EncryptResult encrypted = await cryptoClient
            .EncryptAsync(createEncryptParams(rawValue));
        Assert.Equal(key.Id.ToString(), encrypted.KeyId);

        DecryptResult decrypted = await cryptoClient
            .DecryptAsync(createDecryptParams(encrypted.Ciphertext));
        Assert.Equal(key.Id.ToString(), encrypted.KeyId);
        Assert.Equal(rawValue, decrypted.Plaintext);
    }

    private async Task WrapUnwrapWorks(KeyWrapAlgorithm alg)
    {
        string name = $"encrypt-decrypt-{alg}-{Guid.NewGuid()}";
        string value = $"value for encrypt-decrypt-{alg}-{Guid.NewGuid()}";
        byte[] rawValue = Encoding.UTF8.GetBytes(value);
        KeyVaultKey key = await CreateRsaKeyAsync(name);
        CryptographyClient cryptoClient = CreateCryptoClient(key);

        WrapResult wrapped = await cryptoClient
            .WrapKeyAsync(alg, rawValue);
        Assert.Equal(key.Id.ToString(), wrapped.KeyId);

        UnwrapResult unwrapped = await cryptoClient
            .UnwrapKeyAsync(alg, wrapped.EncryptedKey);
        Assert.Equal(key.Id.ToString(), wrapped.KeyId);
        Assert.Equal(rawValue, unwrapped.Key);
    }
}
