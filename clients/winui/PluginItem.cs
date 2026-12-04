using System.Text.Json.Nodes;

namespace EchoGuardFX.WinUI;

/// <summary>One plugin as the service reports it, ready for the list.</summary>
public sealed class PluginItem
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Version { get; init; }
    public required string Type { get; init; }
    public required string Source { get; init; }
    public bool Enabled { get; init; }
    public required IReadOnlyList<string> Actions { get; init; }

    public string Title => Name;
    public string Subtitle => $"{Id} · v{Version} · {Type} · {Source}{(Enabled ? string.Empty : " · disabled")}";

    public static PluginItem From(JsonNode node)
    {
        var actions = new List<string>();
        if (node["actions"] is JsonObject declared)
        {
            actions.AddRange(declared.Select(pair => pair.Key));
        }
        return new PluginItem
        {
            Id = node["id"]?.GetValue<string>() ?? string.Empty,
            Name = node["name"]?.GetValue<string>() ?? node["id"]?.GetValue<string>() ?? "(unnamed)",
            Version = node["version"]?.GetValue<string>() ?? "0.0.0",
            Type = node["type"]?.GetValue<string>() ?? "unknown",
            Source = node["source"]?.GetValue<string>() ?? "unknown",
            Enabled = node["enabled"]?.GetValue<bool>() ?? false,
            Actions = actions,
        };
    }
}
