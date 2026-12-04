using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace EchoGuardFX.WinUI;

public sealed partial class MainWindow : Window
{
    private readonly GuardianApi _api = new();
    private bool _pluginsLoaded;

    public MainWindow()
    {
        InitializeComponent();
        try
        {
            SystemBackdrop = new MicaBackdrop();
        }
        catch (Exception)
        {
            // Mica needs Windows 11; the window is fully usable without it.
        }
        ServerBox.Text = "http://127.0.0.1:7900";
        EmailBox.Text = "architect@guardianfx.local";
    }

    private void ShowError(string message)
    {
        ErrorBar.Message = message;
        ErrorBar.IsOpen = true;
    }

    private async void SignIn_Click(object sender, RoutedEventArgs e)
    {
        SignInButton.IsEnabled = false;
        try
        {
            await _api.LoginAsync(ServerBox.Text, EmailBox.Text, PasswordBox.Password);
            PasswordBox.Password = string.Empty;
            SignedInText.Text = $"Signed in as {_api.SignedInAs} on {_api.BaseUrl}";
            _pluginsLoaded = false;
            await RefreshOverviewAsync();
        }
        catch (Exception error)
        {
            ShowError(error.Message);
        }
        finally
        {
            SignInButton.IsEnabled = true;
        }
    }

    private async Task RefreshOverviewAsync()
    {
        if (!_api.SignedIn)
        {
            OverviewText.Text = "Sign in to read the live status.";
            return;
        }
        OverviewBusy.IsActive = true;
        try
        {
            var health = await _api.HealthAsync();
            var status = await _api.StatusAsync();
            var plugins = await _api.PluginsAsync();

            var loaded = plugins["plugins"] as JsonArray;
            var enabled = loaded?.Count(item => item?["enabled"]?.GetValue<bool>() == true) ?? 0;
            var devices = status["devices"] as JsonArray;
            var findings = status["findings"] as JsonArray;
            if (findings is null && devices is not null)
            {
                findings = new JsonArray(devices
                    .SelectMany(device => (device?["findings"] as JsonArray)?.ToArray() ?? Array.Empty<JsonNode>())
                    .OfType<JsonNode>()
                    .Select(node => (JsonNode)node.DeepClone())
                    .ToArray());
            }

            OverviewText.Text = string.Join(Environment.NewLine, new[]
            {
                $"Service       {_api.BaseUrl}",
                $"Health        {health["status"]?.GetValue<string>() ?? health.ToJsonString()}",
                $"Version       {health["version"]?.GetValue<string>() ?? "reported by the service" }",
                $"Signed in as  {_api.SignedInAs}",
                $"Plugins       {loaded?.Count ?? 0} loaded, {enabled} enabled",
                $"Devices       {devices?.Count ?? 0} from the last scan",
                $"Findings      {findings?.Count ?? 0}",
                $"Checked       {DateTimeOffset.Now:HH:mm:ss}",
            });
            StatusJson.Text = GuardianApi.Pretty(status);
        }
        catch (Exception error)
        {
            ShowError(error.Message);
        }
        finally
        {
            OverviewBusy.IsActive = false;
        }
    }

    private async void RefreshOverview_Click(object sender, RoutedEventArgs e) => await RefreshOverviewAsync();

    private async Task LoadPluginsAsync()
    {
        PluginBusy.IsActive = true;
        try
        {
            var payload = await _api.PluginsAsync();
            var rows = (payload["plugins"] as JsonArray ?? new JsonArray())
                .OfType<JsonNode>()
                .Select(PluginItem.From)
                .OrderBy(item => item.Source, StringComparer.Ordinal)
                .ThenBy(item => item.Id, StringComparer.Ordinal)
                .ToList();
            PluginList.ItemsSource = rows;
            _pluginsLoaded = true;

            var errors = payload["errors"] as JsonArray;
            PluginErrors.Text = errors is null || errors.Count == 0
                ? $"{rows.Count} plugins loaded."
                : $"{errors.Count} manifest problem(s):\n" + string.Join("\n", errors.Select(item => item?.ToJsonString() ?? string.Empty));
        }
        catch (Exception error)
        {
            ShowError(error.Message);
        }
        finally
        {
            PluginBusy.IsActive = false;
        }
    }

    private async void ReloadPlugins_Click(object sender, RoutedEventArgs e)
    {
        await LoadPluginsAsync();
        DetailTitle.Text = "Select a plugin";
        DetailMeta.Text = string.Empty;
        ResultBox.Text = string.Empty;
        RunButton.IsEnabled = false;
    }

    private void PluginList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (PluginList.SelectedItem is not PluginItem item)
        {
            DetailTitle.Text = "Select a plugin";
            DetailMeta.Text = string.Empty;
            ActionCombo.ItemsSource = null;
            RunButton.IsEnabled = false;
            return;
        }
        DetailTitle.Text = item.Name;
        DetailMeta.Text = $"{item.Id} · v{item.Version} · {item.Type} · {item.Source}{(item.Enabled ? " · enabled" : " · disabled")}";
        ActionCombo.ItemsSource = item.Actions;
        ActionCombo.SelectedIndex = item.Actions.Count > 0 ? 0 : -1;
        RunButton.IsEnabled = item.Actions.Count > 0;
        ResultBox.Text = string.Empty;
    }

    private async void Run_Click(object sender, RoutedEventArgs e)
    {
        if (PluginList.SelectedItem is not PluginItem item || ActionCombo.SelectedItem is not string action)
        {
            return;
        }
        RunButton.IsEnabled = false;
        ResultBox.Text = $"Running {item.Id}.{action} ...";
        try
        {
            var result = await _api.InvokeAsync(item.Id, action);
            ResultBox.Text = GuardianApi.Pretty(result);
        }
        catch (Exception error)
        {
            ResultBox.Text = error.Message;
        }
        finally
        {
            RunButton.IsEnabled = true;
        }
    }

    private async void Nav_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is not NavigationViewItem item)
        {
            return;
        }
        switch (item.Tag as string)
        {
            case "signout":
                _api.SignOut();
                _pluginsLoaded = false;
                SignedInText.Text = "Not connected";
                OverviewText.Text = "Sign in to read the live status.";
                StatusJson.Text = string.Empty;
                PluginList.ItemsSource = null;
                ResultBox.Text = string.Empty;
                sender.SelectedItem = sender.MenuItems[0];
                return;
            case "plugins":
                OverviewPanel.Visibility = Visibility.Collapsed;
                PluginsPanel.Visibility = Visibility.Visible;
                if (!_pluginsLoaded && _api.SignedIn)
                {
                    await LoadPluginsAsync();
                }
                return;
            default:
                OverviewPanel.Visibility = Visibility.Visible;
                PluginsPanel.Visibility = Visibility.Collapsed;
                return;
        }
    }
}
