using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace EchoGuardFX.WinUI;

/// <summary>An error the service returned, with its HTTP status and readable detail.</summary>
public sealed class GuardianApiException : Exception
{
    public int Status { get; }

    public GuardianApiException(int status, string message) : base(message)
    {
        Status = status;
    }
}

/// <summary>
/// HTTP client for a running GuardianFX core service. Every call goes to a real
/// endpoint; nothing is cached or simulated. A 401 is retried once after a token
/// refresh if a refresh token is held.
/// </summary>
public sealed class GuardianApi
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(90) };
    private string _access = string.Empty;
    private string _refresh = string.Empty;

    public string BaseUrl { get; private set; } = "http://127.0.0.1:7900";
    public string SignedInAs { get; private set; } = string.Empty;
    public bool SignedIn => _access.Length > 0;

    public static string NormalizeServer(string server)
    {
        var text = (server ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            throw new ArgumentException("Enter the address of the GuardianFX service, for example http://127.0.0.1:7900.");
        }
        if (!text.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            text = "http://" + text;
        }
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException($"'{server}' is not an http(s) address.");
        }
        return uri.ToString().TrimEnd('/');
    }

    private HttpRequestMessage Request(HttpMethod method, string path, string? json = null)
    {
        var request = new HttpRequestMessage(method, BaseUrl + path);
        if (_access.Length > 0)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _access);
        }
        if (json is not null)
        {
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }
        return request;
    }

    private async Task<JsonNode> SendAsync(HttpRequestMessage request)
    {
        using var response = await _http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
        {
            var detail = body;
            try
            {
                if (JsonNode.Parse(body) is JsonObject payload && payload["detail"] is JsonNode node)
                {
                    detail = node.GetValue<string>();
                }
            }
            catch (JsonException)
            {
            }
            throw new GuardianApiException((int)response.StatusCode, $"{(int)response.StatusCode} {response.ReasonPhrase}: {detail}");
        }
        return JsonNode.Parse(body) ?? new JsonObject();
    }

    private async Task<JsonNode> AuthorizedAsync(HttpMethod method, string path, string? json = null)
    {
        try
        {
            return await SendAsync(Request(method, path, json));
        }
        catch (GuardianApiException error) when (error.Status == 401 && _refresh.Length > 0)
        {
            var refreshed = await SendAsync(Request(HttpMethod.Post, "/api/auth/refresh", "{\"refreshToken\":" + JsonSerializer.Serialize(_refresh) + "}"));
            StoreTokens(refreshed);
            return await SendAsync(Request(method, path, json));
        }
    }

    private void StoreTokens(JsonNode payload)
    {
        _access = payload["accessToken"]?.GetValue<string>() ?? string.Empty;
        _refresh = payload["refreshToken"]?.GetValue<string>() ?? string.Empty;
        SignedInAs = payload["user"]?["email"]?.GetValue<string>() ?? SignedInAs;
    }

    public async Task LoginAsync(string server, string email, string password)
    {
        BaseUrl = NormalizeServer(server);
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrEmpty(password))
        {
            throw new ArgumentException("Email and password are both required.");
        }
        var body = JsonSerializer.Serialize(new { email = email.Trim(), password });
        StoreTokens(await SendAsync(Request(HttpMethod.Post, "/api/auth/login", body)));
    }

    public void SignOut()
    {
        _access = string.Empty;
        _refresh = string.Empty;
        SignedInAs = string.Empty;
    }

    public Task<JsonNode> HealthAsync() => SendAsync(Request(HttpMethod.Get, "/api/health"));

    public Task<JsonNode> StatusAsync() => AuthorizedAsync(HttpMethod.Get, "/api/status");

    public Task<JsonNode> PluginsAsync() => AuthorizedAsync(HttpMethod.Get, "/api/plugins");

    public Task<JsonNode> InvokeAsync(string pluginId, string action)
    {
        var payload = new JsonObject { ["action"] = action, ["payload"] = new JsonObject() };
        return AuthorizedAsync(
            HttpMethod.Post,
            $"/api/plugins/{Uri.EscapeDataString(pluginId)}/invoke",
            payload.ToJsonString());
    }

    public static string Pretty(JsonNode? node) =>
        node is null ? "(no content)" : node.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
}
