using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Win32;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--apply-update")
            return WindowsUpdater.ApplyFromArguments(args);
        return new Application().Run(new SyncWindow());
    }
}

internal sealed class SyncWindow : Window
{
    private enum ReceiverRejoinAction { Preview, Archive, Stage }
    private readonly TextBlock configLabel = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock destinationLabel = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock result = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 16, 0, 0) };
    private readonly TextBlock transferProgressText = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
    private readonly ProgressBar transferProgressBar = new() { Visibility = Visibility.Collapsed, Minimum = 0, Maximum = 100, Height = 12, Margin = new Thickness(0, 4, 0, 0) };
    private readonly Button checkUpdateButton = new() { Content = "更新を確認", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button applyUpdateButton = new() { Content = "更新して再起動", Margin = new Thickness(0, 8, 0, 0), Visibility = Visibility.Collapsed };
    private readonly TextBlock updateStatus = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) };
    private readonly TabControl navigationTabs = new();
    private readonly TabItem writerTab = new() { Header = "共有元・履歴" };
    private readonly TextBlock rtcRouteStatus = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) };
    private readonly Button configButton = new() { Content = "設定ファイルを選択" };
    private readonly Button destinationButton = new() { Content = "保存先を選択" };
    private readonly Button syncButton = new() { Content = "同期を開始", IsEnabled = false };
    private readonly Button recoverReceiverButton = new() { Content = "履歴だけを復旧", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button previewReceiverRejoinButton = new() { Content = "復帰前の差分を確認", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button archiveReceiverRejoinButton = new() { Content = "復帰前のデータを退避", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button stageReceiverRejoinButton = new() { Content = "復帰用データを取得・検証", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button prepareReceiverRejoinButton = new() { Content = "検証済みの復帰先を準備", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button activateReceiverRejoinButton = new() { Content = "復帰先に切り替える", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button resumeReceiverRejoinButton = new() { Content = "中断した復帰を再開", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button cancelButton = new() { Content = "同期を中断", IsEnabled = false, Margin = new Thickness(0, 8, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
    private CancellationTokenSource? cancellation;
    private readonly ListBox originalList = new() { MaxHeight = 240 };
    private readonly Expander originals = new() { Header = "保護原本の一覧", Visibility = Visibility.Collapsed };
    private readonly ListBox conflictList = new() { MaxHeight = 240 };
    private readonly Expander conflicts = new() { Header = "未解決の競合", Visibility = Visibility.Collapsed };
    private readonly ListBox historyList = new() { MaxHeight = 240 };
    private readonly Expander history = new() { Header = "48時間の履歴", Visibility = Visibility.Collapsed };
    private readonly Button createShareButton = new() { Content = "新しい共有を作成", Margin = new Thickness(0, 8, 0, 8) };
    private readonly Button issueJoinButton = new() { Content = "参加キーを発行", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button resumeManagerJoinButton = new() { Content = "参加受付を再開", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button abandonJoinButton = new() { Content = "未使用の参加キーを破棄", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button enterJoinButton = new() { Content = "共有キーで参加", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button resumeJoinButton = new() { Content = "前回の参加を再開", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button resumeNoticeButton = new() { Content = "端末への切り替え通知を再開", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button catchUpJoinedButton = new() { Content = "参加済み共有の履歴を更新", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button updateExistingButton = new() { Content = "共有の世代更新を受け取る", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button resumeExistingButton = new() { Content = "前回の世代更新を再開", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button cancelJoinButton = new() { Content = "参加受付を中断", Margin = new Thickness(0, 8, 0, 0) };
    private readonly TextBlock joinStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button loadPeersButton = new() { Content = "登録端末を確認", Margin = new Thickness(0, 12, 0, 0) };
    private readonly ListBox peerList = new() { MaxHeight = 180 };
    private readonly Button renamePeerButton = new() { Content = "選択した端末の表示名を変更（この端末のみ）", Margin = new Thickness(0, 8, 0, 0) };
    private readonly TextBlock peerStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly ComboBox relayLimitBox = new() { Width = 180, HorizontalAlignment = HorizontalAlignment.Left,
        Margin = new Thickness(0, 4, 0, 0), ItemsSource = new[] { 10, 100, 500, 1024, 5120, 10240 }, SelectedIndex = 1 };
    private readonly Button removePeerButton = new() { Content = "選択した端末を登録解除", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button resumeRevocationButton = new() { Content = "登録解除を再開", Margin = new Thickness(0, 8, 0, 0) };
    private SyncCore.PeerEntry[] loadedPeers = [];
    private readonly Button writerConfigButton = new() { Content = "書き込みピア設定を選択" };
    private readonly TextBlock writerConfigLabel = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button writerStateButton = new() { Content = "書き込みピアの状態フォルダーを選択" };
    private readonly TextBlock writerStateLabel = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button writerSourceButton = new() { Content = "共有元フォルダーを選択" };
    private readonly TextBlock writerSourceLabel = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button refreshWriterButton = new() { Content = "共有元を登録・更新", Margin = new Thickness(0, 12, 0, 0) };
    private readonly Button reviewRecoveredSourceButton = new() { Content = "復旧後の共有元を確認", Margin = new Thickness(0, 12, 0, 0) };
    private readonly Button archiveRecoveredSourceButton = new() { Content = "復旧前の差分を退避", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button verifyRecoveredArchiveButton = new() { Content = "退避データを検証", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button previewRecoveredArchiveButton = new() { Content = "退避データと現在の履歴を照合", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button adoptRecoveredArchiveButton = new() { Content = "選択した退避ファイルを履歴に登録", Margin = new Thickness(0, 8, 0, 0) };
    private readonly ListBox adoptionPreviewList = new() { MaxHeight = 200 };
    private readonly ListBox adoptionDirectoryList = new() { MaxHeight = 160 };
    private readonly Button adoptRecoveredDirectoryButton = new() { Content = "選択した退避フォルダーを履歴に登録", Margin = new Thickness(0, 8, 0, 0) };
    private readonly ListBox recoveredSourceList = new() { MaxHeight = 200 };
    private readonly Button resumeRecoveredSourceButton = new() { Content = "変更操作を再開", Margin = new Thickness(0, 8, 0, 0) };
    private readonly TextBlock recoveredSourceStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button loadMissingButton = new() { Content = "共有元から消えたファイルを確認", Margin = new Thickness(0, 12, 0, 0) };
    private readonly ListBox missingList = new() { MaxHeight = 200 };
    private readonly Button deleteMissingButton = new() { Content = "選択したファイルの削除を同期", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button relocateMissingButton = new() { Content = "選択したファイルの移動先を指定", Margin = new Thickness(0, 8, 0, 0) };
    private readonly TextBlock missingStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button loadWriterProtectionButton = new() { Content = "保護原本と容量を確認", Margin = new Thickness(0, 12, 0, 0) };
    private readonly ListBox writerOriginalList = new() { MaxHeight = 240 };
    private readonly TextBlock writerProtectionStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button catchUpWriterButton = new() { Content = "他のピアから取得", Margin = new Thickness(0, 12, 0, 0) };
    private readonly Button cancelCatchUpButton = new() { Content = "取得を中断", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button loadWriterHistoryButton = new() { Content = "復元できる履歴を確認", Margin = new Thickness(0, 12, 0, 0) };
    private readonly ListBox writerHistoryList = new() { MaxHeight = 240 };
    private readonly Button restoreHistoryButton = new() { Content = "選択した履歴を復元", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button deleteHistoryButton = new() { Content = "選択した履歴を削除", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button deleteAllHistoryButton = new() { Content = "表示中の履歴をすべて削除", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button loadWriterConflictsButton = new() { Content = "競合を確認", Margin = new Thickness(0, 16, 0, 0) };
    private readonly ListBox writerConflictList = new() { MaxHeight = 180 };
    private readonly ListBox writerCandidateList = new() { MaxHeight = 180 };
    private readonly Button resolveConflictButton = new() { Content = "選択した版を採用", Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button startServerButton = new() { Content = "配信を開始", Margin = new Thickness(0, 12, 0, 0) };
    private readonly Button stopServerButton = new() { Content = "配信を停止", Margin = new Thickness(0, 8, 0, 0) };
    private readonly CheckBox autoServe = new() { Content = "次回起動時に配信を開始", Margin = new Thickness(0, 8, 0, 0) };
    private readonly TextBlock serverStatus = new() { Text = "配信停止中", TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock serverRtcRouteStatus = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) };
    private readonly TextBlock writerStatus = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
    private readonly TextBlock historyStatus = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
    private readonly Button inspectIsolatedButton = new() { Content = "旧世代の退避データを確認", Margin = new Thickness(0, 12, 0, 0) };
    private readonly ListBox isolatedList = new() { MaxHeight = 240 };
    private readonly TextBlock isolatedStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock conflictStatus = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
    private readonly CheckBox autoSync = new()
    {
        Content = "10 秒ごとに自動同期",
        Margin = new Thickness(0, 12, 0, 0),
        IsEnabled = false,
    };
    private readonly DispatcherTimer syncTimer = new() { Interval = TimeSpan.FromSeconds(10) };
    private readonly System.Windows.Forms.NotifyIcon tray = new();
    private readonly System.Windows.Forms.ToolStripMenuItem traySync = new("同期を開始");
    private readonly System.Windows.Forms.ToolStripMenuItem trayStartServer = new("配信を開始");
    private readonly System.Windows.Forms.ToolStripMenuItem trayStopServer = new("配信を停止");
    private bool syncing;
    private bool reviewingReceiver;
    private bool recoveredSourceReviewed;
    private bool writerServing;
    private CancellationTokenSource? serverCancellation;
    private CancellationTokenSource? catchUpCancellation;
    private CancellationTokenSource? joinCancellation;
    private bool joining;
    private string? pendingJoinDraft;
    private string? pendingJoinPackage;
    private string? pendingJoinShare;
    private bool pendingJoinConfirmed;
    private string? pendingNoticeConfig;
    private string[] pendingNoticePeers = [];
    private string? pendingNewNoticePrevious;
    private string? pendingNewNoticeRoom;
    private string? pendingManagerConfig;
    private string? pendingManagerState;
    private string? pendingManagerRoom;
    private string[] pendingManagerPeers = [];
    private string? pendingRevocationConfig;
    private string? pendingRevocationState;
    private string? pendingRevocationPeer;
    private string[] pendingRevocationPeers = [];
    private string? pendingExistingPrevious;
    private string? pendingExistingPackage;
    private string? pendingExistingStaged;
    private bool closing;
    private bool checkingUpdate;
    private PreparedUpdate? preparedUpdate;
    private string? configuration;
    private string? destination;
    private string? receiverRejoinArchive;
    private string? receiverRejoinPreparedDestination;
    private string? receiverRejoinPreparedState;
    private string? writerConfiguration;
    private string? writerState;
    private string? writerSource;
    private string? adoptionPreviewArchive;

    public SyncWindow()
    {
        Title = "P2P Sync";
        Width = 560;
        MinWidth = 420;
        Height = 760;
        MinHeight = 440;
        var panel = new StackPanel { Margin = new Thickness(24) };
        var sharePanel = new StackPanel { Margin = new Thickness(24) };
        var writerPanel = new StackPanel { Margin = new Thickness(24) };
        foreach (var action in new[] { refreshWriterButton, reviewRecoveredSourceButton,
            archiveRecoveredSourceButton, verifyRecoveredArchiveButton, previewRecoveredArchiveButton,
            adoptRecoveredArchiveButton,
            resumeRecoveredSourceButton,
            loadMissingButton, deleteMissingButton, relocateMissingButton, loadWriterProtectionButton,
            catchUpWriterButton, cancelCatchUpButton,
            startServerButton, stopServerButton,
            loadWriterHistoryButton, restoreHistoryButton, deleteHistoryButton,
            deleteAllHistoryButton, inspectIsolatedButton, loadWriterConflictsButton, resolveConflictButton })
        {
            action.HorizontalAlignment = HorizontalAlignment.Left;
        }
        panel.Children.Add(new TextBlock { Text = "直接同期", FontSize = 24, FontWeight = FontWeights.SemiBold });
        AddPicker(panel, configButton, configLabel, "接続設定が未選択です");
        AddPicker(panel, destinationButton, destinationLabel, "保存先が未選択です");
        syncButton.Margin = new Thickness(0, 16, 0, 0);
        syncButton.HorizontalAlignment = HorizontalAlignment.Left;
        panel.Children.Add(syncButton);
        recoverReceiverButton.HorizontalAlignment = HorizontalAlignment.Left;
        var recoveryPanel = new StackPanel();
        recoveryPanel.Children.Add(recoverReceiverButton);
        previewReceiverRejoinButton.HorizontalAlignment = HorizontalAlignment.Left;
        archiveReceiverRejoinButton.HorizontalAlignment = HorizontalAlignment.Left;
        stageReceiverRejoinButton.HorizontalAlignment = HorizontalAlignment.Left;
        prepareReceiverRejoinButton.HorizontalAlignment = HorizontalAlignment.Left;
        activateReceiverRejoinButton.HorizontalAlignment = HorizontalAlignment.Left;
        resumeReceiverRejoinButton.HorizontalAlignment = HorizontalAlignment.Left;
        recoveryPanel.Children.Add(previewReceiverRejoinButton);
        recoveryPanel.Children.Add(archiveReceiverRejoinButton);
        recoveryPanel.Children.Add(stageReceiverRejoinButton);
        recoveryPanel.Children.Add(prepareReceiverRejoinButton);
        recoveryPanel.Children.Add(activateReceiverRejoinButton);
        recoveryPanel.Children.Add(resumeReceiverRejoinButton);
        panel.Children.Add(new Expander
        {
            Header = "履歴の復旧・受信先の再参加",
            Content = recoveryPanel,
            Margin = new Thickness(0, 8, 0, 0),
        });
        panel.Children.Add(cancelButton);
        panel.Children.Add(autoSync);
        panel.Children.Add(result);
        panel.Children.Add(transferProgressText);
        panel.Children.Add(transferProgressBar);
        panel.Children.Add(rtcRouteStatus);
        originals.Content = originalList;
        panel.Children.Add(originals);
        conflicts.Content = conflictList;
        panel.Children.Add(conflicts);
        history.Content = historyList;
        panel.Children.Add(history);
        panel.Children.Add(new TextBlock { Text = "アプリの更新", FontSize = 18, Margin = new Thickness(0, 20, 0, 0) });
        panel.Children.Add(checkUpdateButton);
        panel.Children.Add(applyUpdateButton);
        panel.Children.Add(updateStatus);
        sharePanel.Children.Add(new TextBlock { Text = "共有・端末", FontSize = 24, FontWeight = FontWeights.SemiBold });
        sharePanel.Children.Add(createShareButton);
        sharePanel.Children.Add(issueJoinButton);
        sharePanel.Children.Add(resumeManagerJoinButton);
        sharePanel.Children.Add(abandonJoinButton);
        sharePanel.Children.Add(enterJoinButton);
        sharePanel.Children.Add(resumeJoinButton);
        sharePanel.Children.Add(resumeNoticeButton);
        sharePanel.Children.Add(catchUpJoinedButton);
        sharePanel.Children.Add(updateExistingButton);
        sharePanel.Children.Add(resumeExistingButton);
        sharePanel.Children.Add(cancelJoinButton);
        sharePanel.Children.Add(joinStatus);
        sharePanel.Children.Add(loadPeersButton);
        sharePanel.Children.Add(peerList);
        sharePanel.Children.Add(renamePeerButton);
        sharePanel.Children.Add(removePeerButton);
        sharePanel.Children.Add(resumeRevocationButton);
        sharePanel.Children.Add(peerStatus);
        sharePanel.Children.Add(new TextBlock { Text = "TURN中継の上限（MiB・次回接続から）", Margin = new Thickness(0, 16, 0, 0) });
        sharePanel.Children.Add(relayLimitBox);
        sharePanel.Children.Add(new TextBlock { Text = "有効なTURN設定がある場合だけ適用します。TURNはここから有効化されません。",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) });
        writerPanel.Children.Add(new TextBlock { Text = "共有元・履歴", FontSize = 24, FontWeight = FontWeights.SemiBold });
        AddPicker(writerPanel, writerConfigButton, writerConfigLabel, "書き込みピア設定が未選択です");
        AddPicker(writerPanel, writerStateButton, writerStateLabel, "状態フォルダーが未選択です");
        AddPicker(writerPanel, writerSourceButton, writerSourceLabel, "共有元フォルダーが未選択です");
        writerPanel.Children.Add(refreshWriterButton);
        writerPanel.Children.Add(catchUpWriterButton);
        writerPanel.Children.Add(cancelCatchUpButton);
        writerPanel.Children.Add(startServerButton);
        writerPanel.Children.Add(stopServerButton);
        writerPanel.Children.Add(autoServe);
        writerPanel.Children.Add(serverStatus);
        writerPanel.Children.Add(serverRtcRouteStatus);
        writerPanel.Children.Add(writerStatus);
        writerPanel.Children.Add(reviewRecoveredSourceButton);
        writerPanel.Children.Add(recoveredSourceList);
        writerPanel.Children.Add(archiveRecoveredSourceButton);
        writerPanel.Children.Add(verifyRecoveredArchiveButton);
        writerPanel.Children.Add(previewRecoveredArchiveButton);
        writerPanel.Children.Add(adoptionPreviewList);
        writerPanel.Children.Add(adoptRecoveredArchiveButton);
        writerPanel.Children.Add(adoptionDirectoryList);
        writerPanel.Children.Add(adoptRecoveredDirectoryButton);
        writerPanel.Children.Add(resumeRecoveredSourceButton);
        writerPanel.Children.Add(recoveredSourceStatus);
        writerPanel.Children.Add(loadMissingButton);
        writerPanel.Children.Add(missingList);
        writerPanel.Children.Add(deleteMissingButton);
        writerPanel.Children.Add(relocateMissingButton);
        writerPanel.Children.Add(missingStatus);
        writerPanel.Children.Add(new TextBlock { Text = "保護中の共通原本", FontSize = 18, Margin = new Thickness(0, 20, 0, 0) });
        writerPanel.Children.Add(loadWriterProtectionButton);
        writerPanel.Children.Add(writerProtectionStatus);
        writerPanel.Children.Add(writerOriginalList);
        writerPanel.Children.Add(new TextBlock { Text = "履歴", FontSize = 18, Margin = new Thickness(0, 20, 0, 0) });
        writerPanel.Children.Add(loadWriterHistoryButton);
        writerPanel.Children.Add(writerHistoryList);
        writerPanel.Children.Add(restoreHistoryButton);
        writerPanel.Children.Add(deleteHistoryButton);
        writerPanel.Children.Add(deleteAllHistoryButton);
        writerPanel.Children.Add(historyStatus);
        writerPanel.Children.Add(new TextBlock { Text = "旧世代の退避編集", FontSize = 18, Margin = new Thickness(0, 20, 0, 0) });
        writerPanel.Children.Add(inspectIsolatedButton);
        writerPanel.Children.Add(isolatedStatus);
        writerPanel.Children.Add(isolatedList);
        writerPanel.Children.Add(new TextBlock { Text = "競合の解決", FontSize = 18, Margin = new Thickness(0, 20, 0, 0) });
        writerPanel.Children.Add(loadWriterConflictsButton);
        writerPanel.Children.Add(writerConflictList);
        writerPanel.Children.Add(new TextBlock { Text = "採用する版", Margin = new Thickness(0, 8, 0, 0) });
        writerPanel.Children.Add(writerCandidateList);
        writerPanel.Children.Add(resolveConflictButton);
        writerPanel.Children.Add(conflictStatus);
        navigationTabs.Items.Add(new TabItem { Header = "同期", Content = new ScrollViewer
            { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto } });
        navigationTabs.Items.Add(new TabItem { Header = "共有・端末", Content = new ScrollViewer
            { Content = sharePanel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto } });
        writerTab.Content = new ScrollViewer
            { Content = writerPanel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        navigationTabs.Items.Add(writerTab);
        Content = navigationTabs;
        RestorePreferences();
        navigationTabs.SelectedIndex = configuration is not null ? 0
            : writerConfiguration is not null ? 2 : 1;
        var trayMenu = new System.Windows.Forms.ContextMenuStrip();
        trayMenu.Items.Add("画面を開く", null, (_, _) => ShowWindow());
        trayMenu.Items.Add(traySync);
        trayMenu.Items.Add(trayStartServer);
        trayMenu.Items.Add(trayStopServer);
        trayMenu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        trayMenu.Items.Add("終了", null, (_, _) => Close());
        tray.ContextMenuStrip = trayMenu;
        tray.Icon = System.Drawing.SystemIcons.Application;
        tray.Text = "P2P Sync";
        tray.Visible = true;
        tray.DoubleClick += (_, _) => ShowWindow();
        traySync.Click += async (_, _) => await RunSync();
        trayStartServer.Click += async (_, _) => await StartServer();
        trayStopServer.Click += (_, _) => StopServer();
        StateChanged += (_, _) =>
        {
            if (WindowState == WindowState.Minimized)
            {
                Hide();
            }
        };

        configButton.Click += (_, _) => ChoosePath(() =>
        {
            var picker = new OpenFileDialog { Filter = "接続設定 (*.json)|*.json", CheckFileExists = true };
            if (picker.ShowDialog(this) == true)
            {
                configuration = picker.FileName;
                receiverRejoinArchive = null;
                receiverRejoinPreparedDestination = receiverRejoinPreparedState = null;
                configLabel.Text = configuration;
            }
        });
        destinationButton.Click += (_, _) => ChoosePath(() =>
        {
            var picker = new OpenFolderDialog { Title = "同期先フォルダー" };
            if (picker.ShowDialog(this) == true)
            {
                destination = picker.FolderName;
                receiverRejoinArchive = null;
                receiverRejoinPreparedDestination = receiverRejoinPreparedState = null;
                destinationLabel.Text = destination;
            }
        });
        writerConfigButton.Click += (_, _) => ChoosePath(() =>
        {
            var picker = new OpenFileDialog { Filter = "配信設定 (*.json)|*.json", CheckFileExists = true };
            if (picker.ShowDialog(this) == true)
            {
                if (!string.Equals(writerConfiguration, picker.FileName, StringComparison.OrdinalIgnoreCase))
                    autoServe.IsChecked = false;
                writerConfiguration = picker.FileName;
                writerConfigLabel.Text = writerConfiguration;
                writerHistoryList.ItemsSource = null;
                writerConflictList.ItemsSource = null;
                writerCandidateList.ItemsSource = null;
                writerStatus.Text = historyStatus.Text = conflictStatus.Text = "";
                recoveredSourceReviewed = false;
                recoveredSourceList.ItemsSource = null;
                adoptionPreviewArchive = null;
                adoptionPreviewList.ItemsSource = null;
                adoptionDirectoryList.ItemsSource = null;
                ClearWriterProtection();
                SavePreferences();
            }
        });
        createShareButton.Click += async (_, _) => await CreateShare();
        issueJoinButton.Click += async (_, _) => await IssueJoinKey();
        resumeManagerJoinButton.Click += async (_, _) => await ResumeManagerJoin();
        abandonJoinButton.Click += async (_, _) => await AbandonUnpreparedJoin();
        enterJoinButton.Click += async (_, _) => await JoinWithKey(false);
        resumeJoinButton.Click += async (_, _) => await JoinWithKey(true);
        resumeNoticeButton.Click += async (_, _) => await ResumeNotices();
        catchUpJoinedButton.Click += async (_, _) => await CatchUpJoinedPeer();
        updateExistingButton.Click += async (_, _) => await UpdateExistingPeer(false);
        resumeExistingButton.Click += async (_, _) => await UpdateExistingPeer(true);
        loadPeersButton.Click += async (_, _) => await LoadPeers();
        peerList.SelectionChanged += (_, _) => UpdateControls();
        renamePeerButton.Click += async (_, _) => await RenamePeer();
        removePeerButton.Click += async (_, _) => await RemovePeer(false);
        relayLimitBox.SelectionChanged += (_, _) => SavePreferences();
        resumeRevocationButton.Click += async (_, _) => await RemovePeer(true);
        cancelJoinButton.Click += (_, _) =>
        {
            joinCancellation?.Cancel();
            joinStatus.Text = "参加処理を中断しています…";
            UpdateControls();
        };
        writerStateButton.Click += (_, _) => ChoosePath(() =>
        {
            var picker = new OpenFolderDialog { Title = "書き込みピアの状態フォルダー" };
            if (picker.ShowDialog(this) == true)
            {
                if (!string.Equals(writerState, picker.FolderName, StringComparison.OrdinalIgnoreCase))
                    autoServe.IsChecked = false;
                writerState = picker.FolderName;
                writerStateLabel.Text = writerState;
                writerHistoryList.ItemsSource = null;
                writerConflictList.ItemsSource = null;
                writerCandidateList.ItemsSource = null;
                writerStatus.Text = historyStatus.Text = conflictStatus.Text = "";
                recoveredSourceReviewed = false;
                recoveredSourceList.ItemsSource = null;
                adoptionPreviewArchive = null;
                adoptionPreviewList.ItemsSource = null;
                adoptionDirectoryList.ItemsSource = null;
                ClearWriterProtection();
                SavePreferences();
            }
        });
        writerSourceButton.Click += (_, _) => ChoosePath(() =>
        {
            var picker = new OpenFolderDialog { Title = "共有元フォルダー" };
            if (picker.ShowDialog(this) == true)
            {
                writerSource = picker.FolderName;
                writerSourceLabel.Text = writerSource;
                writerStatus.Text = "";
                missingList.ItemsSource = null;
                missingStatus.Text = "";
                recoveredSourceReviewed = false;
                recoveredSourceList.ItemsSource = null;
                SavePreferences();
            }
        });
        refreshWriterButton.Click += async (_, _) => await RefreshWriterTree();
        reviewRecoveredSourceButton.Click += async (_, _) => await ReviewRecoveredSource();
        archiveRecoveredSourceButton.Click += async (_, _) => await ArchiveRecoveredSource();
        verifyRecoveredArchiveButton.Click += async (_, _) => await VerifyRecoveredArchive();
        previewRecoveredArchiveButton.Click += async (_, _) => await PreviewRecoveredArchive();
        adoptRecoveredArchiveButton.Click += async (_, _) => await AdoptRecoveredArchiveFile();
        adoptRecoveredDirectoryButton.Click += async (_, _) => await AdoptRecoveredArchiveDirectory();
        adoptionPreviewList.SelectionChanged += (_, _) => UpdateControls();
        adoptionDirectoryList.SelectionChanged += (_, _) => UpdateControls();
        resumeRecoveredSourceButton.Click += async (_, _) => await ResumeRecoveredSource();
        loadMissingButton.Click += async (_, _) => await LoadMissingFiles();
        deleteMissingButton.Click += async (_, _) => await DeleteMissingFile();
        relocateMissingButton.Click += async (_, _) => await RelocateMissingFile();
        missingList.SelectionChanged += (_, _) => UpdateControls();
        loadWriterProtectionButton.Click += async (_, _) => await LoadWriterProtection();
        catchUpWriterButton.Click += async (_, _) => await CatchUpWriter();
        cancelCatchUpButton.Click += (_, _) =>
        {
            catchUpCancellation?.Cancel();
            writerStatus.Text = "取得を中断しています…";
            UpdateControls();
        };
        loadWriterHistoryButton.Click += async (_, _) => await LoadWriterHistory();
        inspectIsolatedButton.Click += async (_, _) => await InspectIsolatedArchive();
        writerHistoryList.SelectionChanged += (_, _) => UpdateControls();
        restoreHistoryButton.Click += async (_, _) => await RestoreWriterHistory();
        deleteHistoryButton.Click += async (_, _) => await DeleteWriterHistory(false);
        deleteAllHistoryButton.Click += async (_, _) => await DeleteWriterHistory(true);
        loadWriterConflictsButton.Click += async (_, _) => await LoadWriterConflicts();
        writerConflictList.SelectionChanged += (_, _) =>
        {
            writerCandidateList.ItemsSource = (writerConflictList.SelectedItem as SyncCore.WriterConflict)?.Versions;
            UpdateControls();
        };
        writerCandidateList.SelectionChanged += (_, _) => UpdateControls();
        resolveConflictButton.Click += async (_, _) => await ResolveWriterConflict();
        startServerButton.Click += async (_, _) => await StartServer();
        stopServerButton.Click += (_, _) => StopServer();
        autoServe.Checked += (_, _) => SavePreferences();
        autoServe.Unchecked += (_, _) => SavePreferences();
        syncButton.Click += async (_, _) => await RunSync();
        checkUpdateButton.Click += async (_, _) => await CheckForUpdates();
        applyUpdateButton.Click += (_, _) => ApplyPreparedUpdate();
        recoverReceiverButton.Click += async (_, _) => await RunSync(recovery: true);
        previewReceiverRejoinButton.Click += async (_, _) => await ReviewReceiverRejoin(ReceiverRejoinAction.Preview);
        archiveReceiverRejoinButton.Click += async (_, _) => await ReviewReceiverRejoin(ReceiverRejoinAction.Archive);
        stageReceiverRejoinButton.Click += async (_, _) => await ReviewReceiverRejoin(ReceiverRejoinAction.Stage);
        prepareReceiverRejoinButton.Click += async (_, _) => await PrepareReceiverRejoin();
        activateReceiverRejoinButton.Click += async (_, _) => await SwitchReceiverRejoin(false);
        resumeReceiverRejoinButton.Click += async (_, _) => await SwitchReceiverRejoin(true);
        cancelButton.Click += (_, _) =>
        {
            autoSync.IsChecked = false;
            cancellation?.Cancel();
            cancelButton.IsEnabled = false;
            result.Text = "同期を中断しています…";
        };
        autoSync.Checked += async (_, _) =>
        {
            SavePreferences();
            await RunSync();
        };
        autoSync.Unchecked += (_, _) =>
        {
            syncTimer.Stop();
            SavePreferences();
        };
        syncTimer.Tick += async (_, _) => await RunSync();
        Closed += (_, _) =>
        {
            closing = true;
            syncTimer.Stop();
            cancellation?.Cancel();
            catchUpCancellation?.Cancel();
            joinCancellation?.Cancel();
            serverCancellation?.Cancel();
            tray.Visible = false;
            tray.Dispose();
            trayMenu.Dispose();
        };
        Loaded += async (_, _) =>
        {
            UpdateControls();
            _ = CheckForUpdates();
            if (autoServe.IsChecked == true && writerConfiguration is not null && writerState is not null)
            {
                _ = StartServer();
            }
            if (autoSync.IsChecked == true)
            {
                await RunSync();
            }
        };
    }

    private async Task CheckForUpdates()
    {
        if (checkingUpdate || closing)
            return;
        if (!WindowsUpdater.IsReleaseBuild)
        {
            checkUpdateButton.IsEnabled = false;
            updateStatus.Text = "配布版で自動更新を利用できます。";
            return;
        }
        checkingUpdate = true;
        checkUpdateButton.IsEnabled = false;
        updateStatus.Text = "更新を確認しています…";
        try
        {
            var candidate = await Task.Run(WindowsUpdater.CheckAndStageAsync);
            if (closing) return;
            preparedUpdate = candidate;
            applyUpdateButton.Visibility = candidate is null ? Visibility.Collapsed : Visibility.Visible;
            updateStatus.Text = candidate is null ? "公開済みの更新はありません。" :
                $"v{candidate.Version.ToString(3)} を検証済みです。再起動して適用できます。";
        }
        catch (Exception error)
        {
            if (!closing) updateStatus.Text = "更新を確認できませんでした: " + error.Message;
        }
        finally
        {
            checkingUpdate = false;
            if (!closing) checkUpdateButton.IsEnabled = true;
        }
    }

    private void ApplyPreparedUpdate()
    {
        if (preparedUpdate is null || checkingUpdate)
            return;
        if (MessageBox.Show(this,
                "更新のため同期・配信を中断し、アプリを再起動します。続けますか？",
                "P2P Sync 更新", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;
        try
        {
            WindowsUpdater.StartApply(preparedUpdate);
            Close();
        }
        catch (Exception error)
        {
            updateStatus.Text = "更新を開始できませんでした: " + error.Message;
        }
    }

    private void ShowWindow()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private string? AskDeviceName()
    {
        var dialog = new Window
        {
            Title = "新しい共有",
            Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Width = 360,
            Height = 170,
            ResizeMode = ResizeMode.NoResize,
        };
        var panel = new StackPanel { Margin = new Thickness(16) };
        panel.Children.Add(new TextBlock { Text = "この端末の表示名" });
        var name = new TextBox { Text = Environment.MachineName, Margin = new Thickness(0, 8, 0, 12) };
        panel.Children.Add(name);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "キャンセル", Margin = new Thickness(0, 0, 8, 0), MinWidth = 80 };
        var create = new Button { Content = "作成", MinWidth = 80, IsDefault = true };
        cancel.Click += (_, _) => dialog.DialogResult = false;
        create.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(name.Text))
            {
                MessageBox.Show(dialog, "表示名を入力してください。", "新しい共有", MessageBoxButton.OK,
                    MessageBoxImage.Information);
                return;
            }
            dialog.DialogResult = true;
        };
        buttons.Children.Add(cancel);
        buttons.Children.Add(create);
        panel.Children.Add(buttons);
        dialog.Content = panel;
        return dialog.ShowDialog() == true ? name.Text : null;
    }

    private async Task CreateShare()
    {
        if (syncing || writerServing) return;
        var displayName = AskDeviceName();
        if (displayName is null) return;
        var privateRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "P2PSync");
        var shares = Path.Combine(privateRoot, "Shares");
        var output = Path.Combine(shares, Guid.NewGuid().ToString("N"));
        createShareButton.IsEnabled = false;
        writerStatus.Text = "共有を作成しています…";
        try
        {
            Directory.CreateDirectory(shares);
            var (status, created) = await Task.Run(() => SyncCore.CreateShare(output, displayName));
            if (status != 0 || created is null)
            {
                writerStatus.Text = "共有を作成できませんでした。表示名と保存領域を確認してください。";
                return;
            }
            var state = Path.Combine(privateRoot, "State");
            Directory.CreateDirectory(state);
            writerConfiguration = created.ServerConfiguration;
            autoServe.IsChecked = false;
            writerState = state;
            writerSource = null;
            writerConfigLabel.Text = writerConfiguration;
            writerStateLabel.Text = writerState;
            writerSourceLabel.Text = "共有元フォルダーを選択してください";
            writerHistoryList.ItemsSource = null;
            writerConflictList.ItemsSource = null;
            writerCandidateList.ItemsSource = null;
            missingList.ItemsSource = null;
            recoveredSourceReviewed = false;
            ClearWriterProtection();
            SavePreferences();
            writerStatus.Text = $"共有を作成しました（端末 {created.Peer[..12]}）。共有元を選んでください。";
            navigationTabs.SelectedItem = writerTab;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException
            or DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            writerStatus.Text = "共有の作成に失敗しました。アプリと保存領域を確認してください。";
        }
        finally
        {
            UpdateControls();
        }
    }

    private bool? AskJoinRole()
    {
        var dialog = new Window { Owner = this, Title = "参加キーの権限", Width = 360,
            Height = 210, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize };
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(new TextBlock { Text = "参加する端末に許可する操作を選んでください。",
            TextWrapping = TextWrapping.Wrap });
        var role = new ComboBox { Margin = new Thickness(0, 12, 0, 12), SelectedIndex = 0 };
        role.Items.Add("読み取り専用");
        role.Items.Add("読み書き可能");
        panel.Children.Add(role);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "キャンセル", MinWidth = 80,
            Margin = new Thickness(0, 0, 8, 0) };
        var create = new Button { Content = "発行", MinWidth = 80, IsDefault = true };
        cancel.Click += (_, _) => dialog.DialogResult = false;
        create.Click += (_, _) => dialog.DialogResult = true;
        buttons.Children.Add(cancel);
        buttons.Children.Add(create);
        panel.Children.Add(buttons);
        dialog.Content = panel;
        return dialog.ShowDialog() == true ? role.SelectedIndex == 1 : null;
    }

    private Window ShowJoinKey(string key, bool writer)
    {
        var dialog = new Window { Owner = this, Title = "参加キー", Width = 530,
            Height = 260, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(new TextBlock { Text = writer ? "読み書き可能な参加キー" : "読み取り専用の参加キー" });
        panel.Children.Add(new TextBlock { Text = "相手の端末へこのキーを渡してください。参加受付中はこの画面を閉じても構いません。",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 8) });
        var keyBox = new TextBox { Text = key, IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Height = 72 };
        panel.Children.Add(keyBox);
        var copy = new Button { Content = "キーをコピー", HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 8, 0, 0) };
        copy.Click += (_, _) =>
        {
            try { Clipboard.SetText(key); }
            catch (System.Runtime.InteropServices.ExternalException) { joinStatus.Text = "コピーできませんでした。キーを選択してコピーしてください。"; }
        };
        panel.Children.Add(copy);
        dialog.Content = panel;
        dialog.Show();
        return dialog;
    }

    private async Task IssueJoinKey()
    {
        if (joining || syncing || writerServing || writerConfiguration is null || writerState is null
            || pendingManagerRoom is not null || pendingNoticePeers.Length != 0
            || pendingNewNoticeRoom is not null) return;
        var writer = AskJoinRole();
        if (writer is null) return;
        var current = writerConfiguration;
        var state = writerState;
        joinStatus.Text = "参加キーを発行しています…";
        joining = true;
        joinCancellation = new CancellationTokenSource();
        Window? keyDialog = null;
        UpdateControls();
        try
        {
            var (issueStatus, issued) = await Task.Run(() => SyncCore.IssueJoinKey(current, writer.Value));
            if (issueStatus != 0 || issued is null)
            {
                joinStatus.Text = "参加キーを発行できませんでした。共有の管理設定を確認してください。";
                return;
            }
            pendingManagerConfig = current;
            pendingManagerState = state;
            pendingManagerRoom = issued.Room;
            pendingManagerPeers = [];
            SavePreferences();
            keyDialog = ShowJoinKey(issued.Key, writer.Value);
            await ContinueManagerJoin(current, state, issued.Room, joinCancellation.Token);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            joinStatus.Text = "参加受付に失敗しました。アプリと保存領域を確認してください。";
        }
        finally
        {
            if (keyDialog?.IsVisible == true) keyDialog.Close();
            joinCancellation?.Dispose();
            joinCancellation = null;
            joining = false;
            UpdateControls();
        }
    }

    private async Task ContinueManagerJoin(string current, string state, string room, CancellationToken token)
    {
        var (readyStatus, readiness) = await Task.Run(() => SyncCore.JoinReadiness(current, state, room));
        if (readyStatus != 0 || readiness is null)
        {
            // The previous call may have switched the active marker just
            // before the app closed. Rust rechecks the signed stage and marker.
            var (recovered, active) = await Task.Run(() => SyncCore.ActivateJoin(current, state, room));
            if (recovered == 0 && active is not null)
            {
                await CompleteActiveManagerJoin(current, active, state, room, token);
                return;
            }
            joinStatus.Text = "参加端末からの接続を待っています。";
            var delivered = await Task.Run(() => SyncCore.ServeJoin(current, state, room, token,
                message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"参加受付: {message}")));
            if (delivered != 0)
            {
                joinStatus.Text = delivered == 7 ? "参加受付を中断しました。後で再開できます。" :
                    "参加データを配送できませんでした。設定は切り替えていません。";
                return;
            }
            (readyStatus, readiness) = await Task.Run(() => SyncCore.JoinReadiness(current, state, room));
        }
        if (readyStatus != 0 || readiness is null)
        {
            joinStatus.Text = "参加状態を確認できませんでした。世代は切り替えていません。";
            return;
        }
        pendingManagerPeers = readiness.Existing;
        SavePreferences();
        if (readiness.Missing.Any(peer => !readiness.Existing.Contains(peer)))
        {
            joinStatus.Text = "参加端末の受領を待っています。";
            var delivered = await Task.Run(() => SyncCore.ServeJoin(current, state, room, token,
                message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"参加受付: {message}")));
            if (delivered != 0)
            {
                joinStatus.Text = delivered == 7 ? "参加受付を中断しました。後で再開できます。" :
                    "参加端末の受領を確認できませんでした。設定は切り替えていません。";
                return;
            }
            (readyStatus, readiness) = await Task.Run(() => SyncCore.JoinReadiness(current, state, room));
            if (readyStatus != 0 || readiness is null)
            {
                joinStatus.Text = "受領状態を確認できませんでした。世代は切り替えていません。";
                return;
            }
        }
        foreach (var peer in readiness.Missing)
        {
            if (!readiness.Existing.Contains(peer))
            {
                joinStatus.Text = "参加端末の受領が不足しています。世代は切り替えていません。";
                return;
            }
            joinStatus.Text = $"既存端末 {peer[..12]} の準備を待っています…";
            var staged = await Task.Run(() => SyncCore.ServeExistingJoin(current, state, room,
                peer, token, message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"既存端末: {message}")));
            if (staged != 0)
            {
                joinStatus.Text = staged == 7 ? "既存端末の準備を中断しました。後で再開できます。" :
                    "既存端末が次の世代を準備できませんでした。設定は切り替えていません。";
                return;
            }
        }
        (readyStatus, readiness) = await Task.Run(() => SyncCore.JoinReadiness(current, state, room));
        if (readyStatus != 0 || readiness is null || !readiness.Ready)
        {
            joinStatus.Text = "全端末の受領が揃っていません。世代は切り替えていません。";
            return;
        }
        pendingManagerPeers = readiness.Existing;
        SavePreferences();
        var (activationStatus, next) = await Task.Run(() => SyncCore.ActivateJoin(current, state, room));
        if (activationStatus != 0 || next is null)
        {
            joinStatus.Text = "新しい世代を有効化できませんでした。設定は切り替えていません。";
            return;
        }
        await CompleteActiveManagerJoin(current, next, state, room, token);
    }

    private async Task CompleteActiveManagerJoin(string previous, string next, string state,
        string room, CancellationToken token)
    {
        writerConfiguration = next;
        writerConfigLabel.Text = next;
        writerState = state;
        writerStateLabel.Text = state;
        pendingNoticeConfig = next;
        pendingNoticePeers = pendingManagerPeers;
        pendingNewNoticePrevious = previous;
        pendingNewNoticeRoom = room;
        pendingManagerConfig = pendingManagerState = pendingManagerRoom = null;
        pendingManagerPeers = [];
        SavePreferences();
        await NotifyJoiningPeer(token);
        if (pendingNewNoticeRoom is null) await NotifyExistingPeers(token);
        if (pendingNewNoticeRoom is null && pendingNoticePeers.Length == 0)
            joinStatus.Text = "全端末の切り替えを確認しました。新しい世代で配信を開始できます。";
    }

    private async Task ResumeManagerJoin()
    {
        if (joining || syncing || writerServing || pendingManagerConfig is null ||
            pendingManagerState is null || pendingManagerRoom is null) return;
        joining = true;
        joinCancellation = new CancellationTokenSource();
        UpdateControls();
        try
        {
            await ContinueManagerJoin(pendingManagerConfig, pendingManagerState,
                pendingManagerRoom, joinCancellation.Token);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            joinStatus.Text = "参加受付を再開できませんでした。設定と保存領域を確認してください。";
        }
        finally
        {
            joinCancellation.Dispose();
            joinCancellation = null;
            joining = false;
            UpdateControls();
        }
    }

    private async Task AbandonUnpreparedJoin()
    {
        if (joining || syncing || writerServing || pendingManagerConfig is null
            || pendingManagerRoom is null || pendingManagerPeers.Length != 0) return;
        var current = pendingManagerConfig;
        var room = pendingManagerRoom;
        joining = true;
        UpdateControls();
        try
        {
            var status = await Task.Run(() => SyncCore.AbandonUnpreparedJoin(current, room));
            if (status != 0)
            {
                joinStatus.Text = "参加準備が始まっているため、キーを破棄できません。参加受付を再開してください。";
                return;
            }
            pendingManagerConfig = pendingManagerState = pendingManagerRoom = null;
            pendingManagerPeers = [];
            SavePreferences();
            joinStatus.Text = "未使用の参加キーを無効化しました。新しいキーを発行できます。";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            joinStatus.Text = "参加キーを破棄できませんでした。保存領域を確認してください。";
        }
        finally
        {
            joining = false;
            UpdateControls();
        }
    }

    private async Task NotifyExistingPeers(CancellationToken token)
    {
        if (pendingNoticeConfig is null || writerState is null) return;
        while (pendingNoticePeers.Length > 0)
        {
            if (token.IsCancellationRequested)
            {
                joinStatus.Text = "切り替え通知を中断しました。後で再開できます。";
                return;
            }
            var peer = pendingNoticePeers[0];
            joinStatus.Text = $"既存端末 {peer[..12]} の切り替えを待っています…";
            var status = await Task.Run(() => SyncCore.NotifyExistingJoin(pendingNoticeConfig,
                writerState, peer, token,
                message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"切り替え通知: {message}")));
            if (status != 0)
            {
                joinStatus.Text = status == 7 ? "切り替え通知を中断しました。後で再開できます。" :
                    $"端末 {peer[..12]} へ通知できませんでした。後で再開できます。";
                return;
            }
            pendingNoticePeers = pendingNoticePeers.Skip(1).ToArray();
            SavePreferences();
        }
        pendingNoticeConfig = null;
        SavePreferences();
    }

    private async Task NotifyJoiningPeer(CancellationToken token)
    {
        if (pendingNewNoticePrevious is null || pendingNewNoticeRoom is null ||
            pendingNoticeConfig is null || writerState is null) return;
        joinStatus.Text = "参加端末の有効化確認を待っています…";
        var status = await Task.Run(() => SyncCore.ServeJoinActivation(pendingNewNoticePrevious,
            pendingNoticeConfig, writerState, pendingNewNoticeRoom, token,
            message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"参加確認: {message}")));
        if (status != 0)
        {
            joinStatus.Text = status == 7 ? "参加確認を中断しました。後で再開できます。" :
                "参加端末に有効化を通知できませんでした。後で再開できます。";
            return;
        }
        pendingNewNoticePrevious = pendingNewNoticeRoom = null;
        SavePreferences();
    }

    private async Task ResumeNotices()
    {
        if (joining || syncing || writerServing || pendingNoticeConfig is null || writerState is null ||
            (pendingNewNoticeRoom is null && pendingNoticePeers.Length == 0)) return;
        joining = true;
        joinCancellation = new CancellationTokenSource();
        UpdateControls();
        try
        {
            await NotifyJoiningPeer(joinCancellation.Token);
            if (pendingNewNoticeRoom is null) await NotifyExistingPeers(joinCancellation.Token);
            if (pendingNewNoticeRoom is null && pendingNoticePeers.Length == 0)
                joinStatus.Text = "全端末の切り替えを確認しました。新しい世代で配信を開始できます。";
        }
        finally
        {
            joinCancellation.Dispose();
            joinCancellation = null;
            joining = false;
            UpdateControls();
        }
    }

    private async Task LoadPeers()
    {
        var server = writerConfiguration;
        if (server is null && configuration is not null)
        {
            var candidate = Path.Combine(Path.GetDirectoryName(configuration)!, "server.json");
            if (File.Exists(candidate)) server = candidate;
        }
        if (server is null) return;
        loadPeersButton.IsEnabled = false;
        try
        {
            var (status, list) = await Task.Run(() => SyncCore.ListPeers(server));
            if (status != 0 || list is null)
            {
                peerStatus.Text = "登録端末を読み込めませんでした。共有設定を確認してください。";
                return;
            }
            loadedPeers = list.Peers;
            peerList.ItemsSource = loadedPeers.Select(peer =>
            {
                var connection = peer.Connected switch
                {
                    true => "通信中", false => "現在通信なし", _ => "未確認",
                };
                var last = peer.LastSync is { } sync
                    ? $"{(sync.Succeeded ? "成功" : "失敗")} " +
                      $"{DateTimeOffset.FromUnixTimeSeconds(sync.AtUnix).ToLocalTime():yyyy/MM/dd HH:mm}"
                    : "未確認";
                var pull = peer.LastPull is { } completed
                    ? $"{(completed.Succeeded ? "成功" : "失敗")} " +
                      $"{DateTimeOffset.FromUnixTimeSeconds(completed.AtUnix).ToLocalTime():yyyy/MM/dd HH:mm}"
                    : "未確認";
                var nameAndRole = $"{peer.Label}  /  {(peer.Role == "Writer" ? "読み書き" : "読み取り専用")}";
                return peer.Local ? nameAndRole + " (この端末)" :
                    $"{nameAndRole}\n  {connection}  /  最終通信 {last}\n  最終取得 {pull}";
            }).ToArray();
            peerStatus.Text = $"世代 {list.Generation}・{list.Peers.Length} 台。端末一覧を更新しました。";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            peerStatus.Text = "登録端末を読み込めませんでした。";
        }
        finally { UpdateControls(); }
    }

    private string? AskLocalPeerName(string current)
    {
        var dialog = new Window { Owner = this, Title = "この端末での表示名", Width = 420,
            Height = 190, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner };
        var panel = new StackPanel { Margin = new Thickness(16) };
        panel.Children.Add(new TextBlock { Text = "この端末に表示する名前。空欄で元の名前に戻します。",
            TextWrapping = TextWrapping.Wrap });
        var name = new TextBox { Text = current, Margin = new Thickness(0, 8, 0, 12) };
        panel.Children.Add(name);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "キャンセル", Margin = new Thickness(0, 0, 8, 0), MinWidth = 80 };
        var save = new Button { Content = "保存", MinWidth = 80, IsDefault = true };
        cancel.Click += (_, _) => dialog.DialogResult = false;
        save.Click += (_, _) => dialog.DialogResult = true;
        buttons.Children.Add(cancel);
        buttons.Children.Add(save);
        panel.Children.Add(buttons);
        dialog.Content = panel;
        return dialog.ShowDialog() == true ? name.Text : null;
    }

    private async Task RenamePeer()
    {
        if (peerList.SelectedIndex < 0 || peerList.SelectedIndex >= loadedPeers.Length) return;
        var selected = loadedPeers[peerList.SelectedIndex];
        var server = writerConfiguration;
        if (server is null && configuration is not null)
        {
            var candidate = Path.Combine(Path.GetDirectoryName(configuration)!, "server.json");
            if (File.Exists(candidate)) server = candidate;
        }
        if (server is null) return;
        var name = AskLocalPeerName(selected.DisplayName);
        if (name is null) return;
        renamePeerButton.IsEnabled = false;
        try
        {
            var result = await Task.Run(() => SyncCore.SetLocalPeerName(server, selected.Peer, name));
            if (result != 0) { peerStatus.Text = "表示名を保存できませんでした。1～64文字で入力してください。"; return; }
            await LoadPeers();
            peerStatus.Text = "この端末での表示名を更新しました。他端末の表示は変わりません。";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException)
        {
            peerStatus.Text = "表示名を保存できませんでした。";
        }
        finally { UpdateControls(); }
    }

    private async Task RemovePeer(bool resume)
    {
        if (joining || syncing || writerServing || writerState is null) return;
        string current, state, removed;
        if (resume)
        {
            if (pendingRevocationConfig is null || pendingRevocationState is null ||
                pendingRevocationPeer is null) return;
            current = pendingRevocationConfig;
            state = pendingRevocationState;
            removed = pendingRevocationPeer;
        }
        else
        {
            if (writerConfiguration is null || pendingManagerRoom is not null ||
                pendingNoticeConfig is not null || pendingRevocationPeer is not null ||
                peerList.SelectedIndex < 0 || peerList.SelectedIndex >= loadedPeers.Length) return;
            var selected = loadedPeers[peerList.SelectedIndex];
            if (selected.Local) return;
            if (MessageBox.Show(this,
                $"{selected.Label} [{selected.Peer[..12]}] を登録解除します。残る端末が次世代を受け取るまで切り替えません。オフライン端末があれば後で再開できます。",
                "端末の登録解除", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
                return;
            current = writerConfiguration;
            state = writerState;
            removed = selected.Peer;
            pendingRevocationConfig = current;
            pendingRevocationState = state;
            pendingRevocationPeer = removed;
            pendingRevocationPeers = [];
            SavePreferences();
        }
        joining = true;
        joinCancellation = new CancellationTokenSource();
        UpdateControls();
        try { await ContinueRevocation(current, state, removed, joinCancellation.Token); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            joinStatus.Text = "登録解除を完了できませんでした。旧設定を保持して後で再開できます。";
        }
        finally
        {
            joinCancellation.Dispose();
            joinCancellation = null;
            joining = false;
            UpdateControls();
        }
    }

    private async Task ContinueRevocation(string current, string state, string removed,
        CancellationToken token)
    {
        joinStatus.Text = "残る端末の受領状態を確認しています…";
        var (readyStatus, readiness) = await Task.Run(() => SyncCore.RevocationReadiness(
            current, state, removed));
        if (readyStatus != 0 || readiness is null)
        {
            var (recoveredStatus, recovered) = await Task.Run(() => SyncCore.ActivateRevocation(
                current, state, removed));
            if (recoveredStatus == 0 && recovered is not null)
            {
                await CompleteRevocation(recovered, state, token);
                return;
            }
            joinStatus.Text = "登録解除の準備を確認できませんでした。旧設定を保持して後で再開できます。";
            return;
        }
        pendingRevocationPeers = readiness.Existing;
        SavePreferences();
        foreach (var peer in readiness.Missing)
        {
            if (token.IsCancellationRequested) return;
            joinStatus.Text = $"残る端末 {peer[..12]} の準備を待っています…";
            var delivered = await Task.Run(() => SyncCore.ServeRevocation(current, state,
                removed, peer, token,
                message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"登録解除: {message}")));
            if (delivered != 0)
            {
                joinStatus.Text = delivered == 7 ? "登録解除を中断しました。後で再開できます。" :
                    "残る端末の受領を確認できませんでした。旧設定は保持しています。";
                return;
            }
        }
        (readyStatus, readiness) = await Task.Run(() => SyncCore.RevocationReadiness(
            current, state, removed));
        if (readyStatus != 0 || readiness is null || !readiness.Ready)
        {
            joinStatus.Text = "残る全端末の受領が揃っていません。旧設定は保持しています。";
            return;
        }
        pendingRevocationPeers = readiness.Existing;
        SavePreferences();
        var (activationStatus, next) = await Task.Run(() => SyncCore.ActivateRevocation(
            current, state, removed));
        if (activationStatus != 0 || next is null)
        {
            joinStatus.Text = "登録解除を有効化できませんでした。旧設定は保持しています。";
            return;
        }
        await CompleteRevocation(next, state, token);
    }

    private async Task CompleteRevocation(string next, string state, CancellationToken token)
    {
        writerConfiguration = next;
        writerConfigLabel.Text = next;
        writerState = state;
        writerStateLabel.Text = state;
        pendingNoticeConfig = next;
        pendingNoticePeers = pendingRevocationPeers;
        pendingRevocationConfig = pendingRevocationState = pendingRevocationPeer = null;
        pendingRevocationPeers = [];
        SavePreferences();
        await NotifyExistingPeers(token);
        if (pendingNoticePeers.Length == 0)
        {
            await LoadPeers();
            joinStatus.Text = "登録解除を有効化し、残る全端末の切り替えを確認しました。";
        }
    }

    private (string Key, string Name)? AskJoinDetails()
    {
        var dialog = new Window { Owner = this, Title = "共有キーで参加", Width = 530,
            Height = 290, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(new TextBlock { Text = "管理端末から受け取った共有キーを貼り付けてください。" });
        var key = new TextBox { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            Height = 80, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Margin = new Thickness(0, 8, 0, 8) };
        panel.Children.Add(key);
        panel.Children.Add(new TextBlock { Text = "この端末の表示名" });
        var name = new TextBox { Text = Environment.MachineName, Margin = new Thickness(0, 4, 0, 12) };
        panel.Children.Add(name);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "キャンセル", MinWidth = 80,
            Margin = new Thickness(0, 0, 8, 0) };
        var join = new Button { Content = "参加", MinWidth = 80, IsDefault = true };
        cancel.Click += (_, _) => dialog.DialogResult = false;
        join.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(key.Text) || string.IsNullOrWhiteSpace(name.Text))
            {
                MessageBox.Show(dialog, "共有キーと表示名を入力してください。", "共有に参加",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            dialog.DialogResult = true;
        };
        buttons.Children.Add(cancel);
        buttons.Children.Add(join);
        panel.Children.Add(buttons);
        dialog.Content = panel;
        return dialog.ShowDialog() == true ? (key.Text.Trim(), name.Text) : null;
    }

    private async Task JoinWithKey(bool resume)
    {
        if (joining || syncing || writerServing) return;
        if (resume && pendingJoinConfirmed && configuration is not null && pendingJoinShare is not null
            && configuration != Path.Combine(pendingJoinShare, "direct.json")) return;
        var details = resume ? null : AskJoinDetails();
        if (!resume && details is null) return;
        if (resume && (pendingJoinDraft is null || pendingJoinPackage is null || pendingJoinShare is null)) return;
        joining = true;
        joinCancellation = new CancellationTokenSource();
        joinStatus.Text = "参加の準備をしています…";
        UpdateControls();
        try
        {
            string draft;
            string package;
            string share;
            var privateRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "P2PSync");
            if (resume)
            {
                draft = pendingJoinDraft!;
                package = pendingJoinPackage!;
                share = pendingJoinShare!;
            }
            else
            {
                var id = Guid.NewGuid().ToString("N");
                var drafts = Path.Combine(privateRoot, "JoinDrafts");
                var packages = Path.Combine(privateRoot, "JoinPackages");
                var shares = Path.Combine(privateRoot, "Shares");
                foreach (var folder in new[] { drafts, packages, shares }) Directory.CreateDirectory(folder);
                draft = Path.Combine(drafts, id);
                package = Path.Combine(packages, id);
                share = Path.Combine(shares, id);
                var (beginStatus, _) = await Task.Run(() => SyncCore.BeginJoin(details!.Value.Key,
                    details.Value.Name, draft));
                if (beginStatus != 0)
                {
                    joinStatus.Text = "共有キーを確認できませんでした。期限と入力内容を確認してください。";
                    return;
                }
                pendingJoinDraft = draft;
                pendingJoinPackage = package;
                pendingJoinShare = share;
                pendingJoinConfirmed = false;
                SavePreferences();
            }
            var token = joinCancellation.Token;
            if (token.IsCancellationRequested) return;
            if (!File.Exists(Path.Combine(package, "package.json")))
            {
                joinStatus.Text = "管理端末へ接続しています…";
                var fetched = await Task.Run(() => SyncCore.FetchJoin(draft, package, token,
                    message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"参加接続: {message}")));
                if (fetched != 0)
                {
                    joinStatus.Text = fetched == 7 ? "参加を中断しました。後で再開できます。" :
                        "参加データを受信できませんでした。管理端末の受付と通信状態を確認してください。";
                    return;
                }
            }
            if (token.IsCancellationRequested) return;
            joinStatus.Text = "受信した参加データを検証しています…";
            var (acceptStatus, joined) = await Task.Run(() => SyncCore.AcceptJoin(draft, package, share));
            if (acceptStatus != 0 || joined is null)
            {
                joinStatus.Text = "参加データを検証できませんでした。既存の設定は維持しています。";
                return;
            }
            joinStatus.Text = "管理端末の有効化を確認しています…";
            var privateState = privateRoot;
            Directory.CreateDirectory(privateState);
            var confirmed = await Task.Run(() => SyncCore.ConfirmJoinActivation(draft,
                joined.ServerConfiguration, privateState, token,
                message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"有効化確認: {message}")));
            if (confirmed != 0)
            {
                joinStatus.Text = confirmed == 7 ? "有効化確認を中断しました。後で再開できます。" :
                    "管理端末の有効化を確認できませんでした。後で再開できます。";
                return;
            }
            // Joined writers and direct receivers share one generation marker.
            // A manager created by CreateShare retains its separate State root.
            var state = privateRoot;
            var received = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                "P2PSync", joined.Share);
            Directory.CreateDirectory(state);
            Directory.CreateDirectory(received);
            autoSync.IsChecked = false;
            configuration = joined.DirectConfiguration;
            configLabel.Text = configuration;
            destination = received;
            destinationLabel.Text = destination;
            if (joined.Role == "Writer")
            {
                writerConfiguration = joined.ServerConfiguration;
                autoServe.IsChecked = false;
                writerConfigLabel.Text = writerConfiguration;
                writerState = state;
                writerStateLabel.Text = writerState;
                writerSource = null;
                writerSourceLabel.Text = "共有元フォルダーを選択してください";
            }
            pendingJoinConfirmed = true;
            SavePreferences();
            joinStatus.Text = $"管理端末の有効化を確認しました（{(joined.Role == "Writer" ? "読み書き可能" : "読み取り専用")}）。同期できます。通知の受領確認が必要なら再送できます。";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            joinStatus.Text = "参加に失敗しました。保存領域とアプリを確認してください。";
        }
        finally
        {
            joinCancellation?.Dispose();
            joinCancellation = null;
            joining = false;
            UpdateControls();
        }
    }

    private string? JoinedConfigDirectory()
    {
        if (configuration is not string config || Path.GetFileName(config) != "direct.json") return null;
        var folder = Path.GetDirectoryName(config);
        if (folder is null) return null;
        var parent = Path.GetDirectoryName(folder);
        var baseFolder = Path.GetFileName(parent) == "generations" && parent is not null
            ? Path.GetDirectoryName(parent) : folder;
        return baseFolder is not null && File.Exists(Path.Combine(baseFolder, "join-request.bin"))
            ? folder : null;
    }

    private async Task CatchUpJoinedPeer()
    {
        var folder = JoinedConfigDirectory();
        if (closing || joining || syncing || writerServing || folder is null) return;
        var config = Path.Combine(folder, "server.json");
        var peers = Path.Combine(folder, "direct.json");
        var rtc = Path.Combine(folder, "rtc.json");
        if (!File.Exists(config) || !File.Exists(rtc))
        {
            joinStatus.Text = "参加済み共有の設定が見つかりません。";
            return;
        }
        var state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "P2PSync");
        joining = true;
        joinCancellation = new CancellationTokenSource();
        using var bridgeStop = CancellationTokenSource.CreateLinkedTokenSource(joinCancellation.Token);
        UpdateControls();
        Task<int>? bridge = null;
        try
        {
            joinStatus.Text = "管理端末の通常配信に接続しています…";
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var relayLimit = UserRelayLimitBytes;
            bridge = Task.Run(() =>
            {
                var status = SyncCore.RunRtcBridge(rtc, relayLimit, bridgeStop.Token, phase =>
                {
                    if (phase == "ready") ready.TrySetResult();
                    if (phase == "failed") ready.TrySetException(new IOException("WebRTC 接続に失敗しました。"));
                    if (phase.StartsWith("route:"))
                        Dispatcher.BeginInvoke(() => joinStatus.Text = SyncCore.RtcStatusText(phase));
                });
                ready.TrySetException(new IOException($"WebRTC 接続が終了しました: {status}"));
                return status;
            });
            var completed = await Task.WhenAny(ready.Task,
                Task.Delay(TimeSpan.FromSeconds(20), joinCancellation.Token));
            if (completed != ready.Task) throw new IOException("WebRTC 接続がタイムアウトしました。");
            await ready.Task;
            var fetched = await Task.Run(() => SyncCore.CatchUpWriter(config, state, peers,
                joinCancellation.Token));
            joinStatus.Text = fetched.Status == 0
                ? $"共有履歴を更新しました（新しい変更 {fetched.EventsAdded} 件）。次の世代を準備できます。"
                : fetched.Status == 7 ? "履歴の更新を中断しました。" :
                    "共有履歴を更新できませんでした。管理端末の通常配信を確認してください。";
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or
            DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            joinStatus.Text = joinCancellation.IsCancellationRequested ? "履歴の更新を中断しました。" :
                "共有履歴を更新できませんでした。管理端末の通常配信と接続を確認してください。";
        }
        finally
        {
            bridgeStop.Cancel();
            if (bridge is not null) await Task.WhenAny(bridge, Task.Delay(TimeSpan.FromSeconds(5)));
            joinCancellation.Dispose();
            joinCancellation = null;
            joining = false;
            UpdateControls();
        }
    }

    private async Task UpdateExistingPeer(bool resume)
    {
        var folder = JoinedConfigDirectory();
        if (closing || joining || syncing || writerServing || folder is null) return;
        if (resume && (pendingExistingPrevious is null || pendingExistingPackage is null)) return;
        if (!resume && pendingExistingPrevious is not null) return;
        joining = true;
        joinCancellation = new CancellationTokenSource();
        UpdateControls();
        try
        {
            var state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "P2PSync");
            var packages = Path.Combine(state, "JoinPackages");
            Directory.CreateDirectory(packages);
            var previous = resume ? pendingExistingPrevious! : Path.Combine(folder, "server.json");
            var package = resume ? pendingExistingPackage! : Path.Combine(packages, Guid.NewGuid().ToString("N"));
            if (!resume)
            {
                pendingExistingPrevious = previous;
                pendingExistingPackage = package;
                pendingExistingStaged = null;
                SavePreferences();
            }
            var token = joinCancellation.Token;
            joinStatus.Text = "管理端末と保存済みの世代を確認しています…";
            var (fetchStatus, received) = await Task.Run(() => SyncCore.FetchExistingJoin(previous,
                state, package, token,
                message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"世代受信: {message}")));
            if (fetchStatus != 0 || received is null)
            {
                joinStatus.Text = fetchStatus == 7 ? "世代受信を中断しました。後で再開できます。" :
                    "次の世代を受信できませんでした。管理端末の受付と通信状態を確認してください。";
                return;
            }
            var staged = received.ServerConfiguration;
            var activatedDuringFetch = received.Activated;
            pendingExistingStaged = staged;
            SavePreferences();
            if (token.IsCancellationRequested) return;
            if (!activatedDuringFetch) joinStatus.Text = "管理端末の有効化通知を待っています…";
            var activated = activatedDuringFetch ? 0 : await Task.Run(() => SyncCore.ApplyExistingJoin(previous, staged,
                state, token, message => Dispatcher.BeginInvoke(() => joinStatus.Text = $"切り替え: {message}")));
            if (activated != 0)
            {
                joinStatus.Text = activated == 7 ? "切り替え待ちを中断しました。後で再開できます。" :
                    "新しい世代へ切り替えられませんでした。旧設定を保持しています。";
                return;
            }
            var newFolder = Path.GetDirectoryName(staged)!;
            if (writerConfiguration == previous)
            {
                writerConfiguration = staged;
                writerConfigLabel.Text = staged;
            }
            configuration = Path.Combine(newFolder, "direct.json");
            configLabel.Text = configuration;
            pendingExistingPrevious = pendingExistingPackage = pendingExistingStaged = null;
            SavePreferences();
            joinStatus.Text = "新しい世代を検証して切り替えました。受信・配信を再開できます。";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            DllNotFoundException or EntryPointNotFoundException or JsonException)
        {
            joinStatus.Text = "世代更新を完了できませんでした。旧設定を保持して再開できます。";
        }
        finally
        {
            joinCancellation?.Dispose();
            joinCancellation = null;
            joining = false;
            UpdateControls();
        }
    }

    private void ChoosePath(Action choose)
    {
        syncTimer.Stop();
        try
        {
            var previous = (configuration, destination);
            choose();
            if (previous != (configuration, destination))
            {
                result.Text = "";
                originalList.ItemsSource = null;
                originals.Visibility = Visibility.Collapsed;
                conflictList.ItemsSource = null;
                conflicts.Visibility = Visibility.Collapsed;
                historyList.ItemsSource = null;
                history.Visibility = Visibility.Collapsed;
                SavePreferences();
            }
        }
        finally
        {
            UpdateControls();
        }
    }

    private sealed record Preferences(string? Configuration, string? Destination, bool AutomaticSync,
        string? WriterConfiguration, string? WriterState, string? WriterSource,
        string? PendingJoinDraft = null, string? PendingJoinPackage = null, string? PendingJoinShare = null,
        string? PendingNoticeConfig = null, string[]? PendingNoticePeers = null,
        string? PendingManagerConfig = null, string? PendingManagerState = null,
        string? PendingManagerRoom = null, string[]? PendingManagerPeers = null,
        string? PendingNewNoticePrevious = null, string? PendingNewNoticeRoom = null,
        bool PendingJoinConfirmed = false,
        string? PendingExistingPrevious = null, string? PendingExistingPackage = null,
        string? PendingExistingStaged = null,
        string? PendingRevocationConfig = null, string? PendingRevocationState = null,
        string? PendingRevocationPeer = null, string[]? PendingRevocationPeers = null,
        string? ReceiverRejoinArchive = null,
        string? ReceiverRejoinPreparedDestination = null,
        string? ReceiverRejoinPreparedState = null,
        bool AutomaticServe = false,
        int RelayLimitMiB = 100);

    private ulong UserRelayLimitBytes => (ulong)(relayLimitBox.SelectedItem is int value ? value : 100)
        * 1024UL * 1024UL;

    private static string PreferencesPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "P2PSync", "preferences.json");

    private void RestorePreferences()
    {
        try
        {
            if (!File.Exists(PreferencesPath))
            {
                return;
            }
            var preferences = JsonSerializer.Deserialize<Preferences>(File.ReadAllText(PreferencesPath));
            if (preferences is null)
            {
                return;
            }
            configuration = File.Exists(preferences.Configuration) ? preferences.Configuration : null;
            destination = Directory.Exists(preferences.Destination) ? preferences.Destination : null;
            receiverRejoinArchive = configuration is not null && destination is not null
                && Directory.Exists(preferences.ReceiverRejoinArchive)
                ? preferences.ReceiverRejoinArchive : null;
            receiverRejoinPreparedDestination = receiverRejoinArchive is not null
                && Directory.Exists(preferences.ReceiverRejoinPreparedDestination)
                ? preferences.ReceiverRejoinPreparedDestination : null;
            receiverRejoinPreparedState = receiverRejoinArchive is not null
                && Directory.Exists(preferences.ReceiverRejoinPreparedState)
                ? preferences.ReceiverRejoinPreparedState : null;
            writerConfiguration = File.Exists(preferences.WriterConfiguration) ? preferences.WriterConfiguration : null;
            writerState = Directory.Exists(preferences.WriterState) ? preferences.WriterState : null;
            writerSource = Directory.Exists(preferences.WriterSource) ? preferences.WriterSource : null;
            pendingJoinDraft = Directory.Exists(preferences.PendingJoinDraft) ? preferences.PendingJoinDraft : null;
            pendingJoinPackage = preferences.PendingJoinPackage;
            pendingJoinShare = preferences.PendingJoinShare;
            pendingJoinConfirmed = preferences.PendingJoinConfirmed;
            pendingNoticeConfig = File.Exists(preferences.PendingNoticeConfig) ? preferences.PendingNoticeConfig : null;
            pendingNoticePeers = preferences.PendingNoticePeers ?? [];
            pendingNewNoticePrevious = File.Exists(preferences.PendingNewNoticePrevious)
                ? preferences.PendingNewNoticePrevious : null;
            pendingNewNoticeRoom = pendingNewNoticePrevious is not null && pendingNoticeConfig is not null
                ? preferences.PendingNewNoticeRoom : null;
            pendingManagerConfig = File.Exists(preferences.PendingManagerConfig) ? preferences.PendingManagerConfig : null;
            pendingManagerState = Directory.Exists(preferences.PendingManagerState) ? preferences.PendingManagerState : null;
            pendingManagerRoom = pendingManagerConfig is not null && pendingManagerState is not null
                ? preferences.PendingManagerRoom : null;
            pendingManagerPeers = preferences.PendingManagerPeers ?? [];
            pendingRevocationConfig = File.Exists(preferences.PendingRevocationConfig)
                ? preferences.PendingRevocationConfig : null;
            pendingRevocationState = Directory.Exists(preferences.PendingRevocationState)
                ? preferences.PendingRevocationState : null;
            pendingRevocationPeer = pendingRevocationConfig is not null && pendingRevocationState is not null
                ? preferences.PendingRevocationPeer : null;
            pendingRevocationPeers = preferences.PendingRevocationPeers ?? [];
            pendingExistingPrevious = File.Exists(preferences.PendingExistingPrevious)
                ? preferences.PendingExistingPrevious : null;
            pendingExistingPackage = pendingExistingPrevious is not null
                ? preferences.PendingExistingPackage : null;
            pendingExistingStaged = File.Exists(preferences.PendingExistingStaged)
                ? preferences.PendingExistingStaged : null;
            configLabel.Text = configuration ?? "接続設定をもう一度選択してください";
            destinationLabel.Text = destination ?? "保存先をもう一度選択してください";
            writerConfigLabel.Text = writerConfiguration ?? "書き込みピア設定を選択してください";
            writerStateLabel.Text = writerState ?? "書き込みピアの状態フォルダーを選択してください";
            writerSourceLabel.Text = writerSource ?? "共有元フォルダーを選択してください";
            autoSync.IsChecked = preferences.AutomaticSync;
            autoServe.IsChecked = preferences.AutomaticServe
                && writerConfiguration is not null && writerState is not null;
            relayLimitBox.SelectedItem = new[] { 10, 100, 500, 1024, 5120, 10240 }
                .Contains(preferences.RelayLimitMiB) ? preferences.RelayLimitMiB : 100;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            result.Text = "保存した設定を読み込めませんでした。設定ファイルと保存先を選択してください。";
        }
    }

    private void SavePreferences()
    {
        string temporary = PreferencesPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(PreferencesPath)!);
            var preferences = new Preferences(configuration, destination, autoSync.IsChecked == true,
                writerConfiguration, writerState, writerSource,
                pendingJoinDraft, pendingJoinPackage, pendingJoinShare,
                pendingNoticeConfig, pendingNoticePeers,
                pendingManagerConfig, pendingManagerState, pendingManagerRoom, pendingManagerPeers,
                pendingNewNoticePrevious, pendingNewNoticeRoom, pendingJoinConfirmed,
                pendingExistingPrevious, pendingExistingPackage, pendingExistingStaged,
                pendingRevocationConfig, pendingRevocationState, pendingRevocationPeer,
                pendingRevocationPeers, receiverRejoinArchive,
                receiverRejoinPreparedDestination, receiverRejoinPreparedState,
                autoServe.IsChecked == true,
                relayLimitBox.SelectedItem is int value ? value : 100);
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(file, preferences);
                file.Flush(flushToDisk: true);
            }
            File.Move(temporary, PreferencesPath, overwrite: true);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            result.Text = "設定を保存できませんでした。";
        }
        finally
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // A failed cleanup must not interrupt synchronization.
            }
        }
    }

    private void UpdateControls()
    {
        if (closing)
        {
            return;
        }
        bool ready = configuration is not null && destination is not null;
        bool busy = syncing || joining;
        recoverReceiverButton.IsEnabled = ready && !busy;
        previewReceiverRejoinButton.IsEnabled = archiveReceiverRejoinButton.IsEnabled = ready && !busy;
        stageReceiverRejoinButton.IsEnabled = ready && !busy && receiverRejoinArchive is not null
            && Directory.Exists(receiverRejoinArchive);
        prepareReceiverRejoinButton.IsEnabled = stageReceiverRejoinButton.IsEnabled && !writerServing
            && File.Exists(receiverRejoinArchive + ".staged.db")
            && Directory.Exists(receiverRejoinArchive + ".staged-files");
        activateReceiverRejoinButton.IsEnabled = ready && !busy && !writerServing
            && receiverRejoinPreparedDestination is not null && receiverRejoinPreparedState is not null
            && Directory.Exists(receiverRejoinPreparedDestination)
            && Directory.Exists(receiverRejoinPreparedState);
        resumeReceiverRejoinButton.IsEnabled = ready && !busy && !writerServing;
        configButton.IsEnabled = destinationButton.IsEnabled = !busy;
        writerConfigButton.IsEnabled = writerStateButton.IsEnabled = !busy && !writerServing;
        createShareButton.IsEnabled = !busy && !writerServing;
        issueJoinButton.IsEnabled = !busy && !writerServing && writerConfiguration is not null
            && writerState is not null && pendingManagerRoom is null && pendingNoticePeers.Length == 0
            && pendingNewNoticeRoom is null && pendingRevocationPeer is null;
        resumeManagerJoinButton.IsEnabled = !busy && !writerServing && pendingManagerConfig is not null
            && pendingManagerState is not null && pendingManagerRoom is not null;
        abandonJoinButton.IsEnabled = !busy && !writerServing && pendingManagerConfig is not null
            && pendingManagerRoom is not null && pendingManagerPeers.Length == 0;
        enterJoinButton.IsEnabled = !busy && !writerServing;
        resumeJoinButton.IsEnabled = !busy && !writerServing && pendingJoinDraft is not null
            && pendingJoinPackage is not null && pendingJoinShare is not null
            && (!pendingJoinConfirmed || configuration == Path.Combine(pendingJoinShare, "direct.json"));
        resumeJoinButton.Content = pendingJoinShare is not null && configuration is not null
            && configuration == Path.Combine(pendingJoinShare, "direct.json")
            ? "参加確認を再送" : "前回の参加を再開";
        resumeNoticeButton.IsEnabled = !busy && !writerServing && pendingNoticeConfig is not null
            && (pendingNoticePeers.Length > 0 || pendingNewNoticeRoom is not null) && writerState is not null;
        loadPeersButton.IsEnabled = !busy && (writerConfiguration is not null || configuration is not null);
        renamePeerButton.IsEnabled = !busy && (writerConfiguration is not null || configuration is not null)
            && peerList.SelectedIndex >= 0 && peerList.SelectedIndex < loadedPeers.Length;
        removePeerButton.IsEnabled = !busy && !writerServing && writerConfiguration is not null
            && writerState is not null && File.Exists(Path.Combine(Path.GetDirectoryName(writerConfiguration)!,
                "authority-key.bin")) && pendingManagerRoom is null && pendingRevocationPeer is null
            && pendingNoticeConfig is null && peerList.SelectedIndex >= 0
            && peerList.SelectedIndex < loadedPeers.Length && !loadedPeers[peerList.SelectedIndex].Local;
        resumeRevocationButton.IsEnabled = !busy && !writerServing && pendingRevocationConfig is not null
            && pendingRevocationState is not null && pendingRevocationPeer is not null;
        catchUpJoinedButton.IsEnabled = !busy && !writerServing && JoinedConfigDirectory() is not null;
        updateExistingButton.IsEnabled = !busy && !writerServing && JoinedConfigDirectory() is not null
            && pendingExistingPrevious is null;
        resumeExistingButton.IsEnabled = !busy && !writerServing && pendingExistingPrevious is not null
            && pendingExistingPackage is not null;
        cancelJoinButton.IsEnabled = joining && joinCancellation?.IsCancellationRequested == false;
        writerSourceButton.IsEnabled = !busy && !writerServing;
        refreshWriterButton.IsEnabled = !busy && !writerServing && writerConfiguration is not null
            && writerState is not null && writerSource is not null;
        reviewRecoveredSourceButton.IsEnabled = refreshWriterButton.IsEnabled;
        archiveRecoveredSourceButton.IsEnabled = refreshWriterButton.IsEnabled;
        verifyRecoveredArchiveButton.IsEnabled = !busy && !writerServing;
        previewRecoveredArchiveButton.IsEnabled = !busy && !writerServing
            && writerConfiguration is not null && writerState is not null;
        adoptRecoveredArchiveButton.IsEnabled = previewRecoveredArchiveButton.IsEnabled
            && adoptionPreviewArchive is not null
            && adoptionPreviewList.SelectedItem is SyncCore.AdoptionCandidate selected
            && selected.Status is "different" or "deleted_path" or "unmatched_path";
        adoptRecoveredDirectoryButton.IsEnabled = previewRecoveredArchiveButton.IsEnabled
            && adoptionPreviewArchive is not null
            && adoptionDirectoryList.SelectedItem is SyncCore.AdoptionDirectoryCandidate directory
            && directory.Status == "unmatched_path";
        resumeRecoveredSourceButton.IsEnabled = refreshWriterButton.IsEnabled && recoveredSourceReviewed
            && recoveredSourceList.Items.Count == 0;
        loadMissingButton.IsEnabled = refreshWriterButton.IsEnabled;
        deleteMissingButton.IsEnabled = loadMissingButton.IsEnabled
            && missingList.SelectedItem is SyncCore.MissingSourceFile;
        relocateMissingButton.IsEnabled = deleteMissingButton.IsEnabled;
        loadWriterProtectionButton.IsEnabled = !busy && !writerServing && writerConfiguration is not null
            && writerState is not null;
        catchUpWriterButton.IsEnabled = !busy && !writerServing && writerConfiguration is not null
            && writerState is not null;
        cancelCatchUpButton.IsEnabled = catchUpCancellation?.IsCancellationRequested == false;
        startServerButton.IsEnabled = !busy && !writerServing && writerConfiguration is not null && writerState is not null;
        autoServe.IsEnabled = writerConfiguration is not null && writerState is not null;
        stopServerButton.IsEnabled = writerServing && serverCancellation?.IsCancellationRequested == false;
        trayStartServer.Enabled = startServerButton.IsEnabled;
        trayStopServer.Enabled = stopServerButton.IsEnabled;
        loadWriterHistoryButton.IsEnabled = !busy && !writerServing && writerConfiguration is not null && writerState is not null;
        inspectIsolatedButton.IsEnabled = !busy && writerConfiguration is not null;
        loadWriterConflictsButton.IsEnabled = loadWriterHistoryButton.IsEnabled;
        restoreHistoryButton.IsEnabled = loadWriterHistoryButton.IsEnabled
            && writerHistoryList.SelectedItem is SyncCore.WriterHistoryEntry { CurrentHeads.Length: 1 };
        deleteHistoryButton.IsEnabled = loadWriterHistoryButton.IsEnabled
            && writerHistoryList.SelectedItem is SyncCore.WriterHistoryEntry;
        deleteAllHistoryButton.IsEnabled = loadWriterHistoryButton.IsEnabled
            && writerHistoryList.ItemsSource is SyncCore.WriterHistoryEntry[] { Length: > 0 };
        resolveConflictButton.IsEnabled = loadWriterConflictsButton.IsEnabled
            && writerConflictList.SelectedItem is SyncCore.WriterConflict { Versions.Length: >= 2 } conflict
            && !conflict.Versions.Any(version => version.Kind == "directory")
            && writerCandidateList.SelectedItem is SyncCore.WriterConflictVersion;
        syncButton.IsEnabled = ready && !busy;
        traySync.Enabled = ready && !busy;
        tray.Text = joining ? "P2P Sync - 参加受付中" : syncing ? "P2P Sync - 同期中" : writerServing ? "P2P Sync - 配信中" : "P2P Sync";
        cancelButton.IsEnabled = syncing && !reviewingReceiver && cancellation?.IsCancellationRequested == false;
        autoSync.IsEnabled = ready && !joining;
        if (ready && !busy && autoSync.IsChecked == true)
        {
            syncTimer.Start();
        }
        else
        {
            syncTimer.Stop();
        }
    }

    private void ClearWriterProtection()
    {
        writerOriginalList.ItemsSource = null;
        writerProtectionStatus.Text = "";
        missingList.ItemsSource = null;
        missingStatus.Text = "";
    }

    private static void AddPicker(StackPanel panel, Button button, TextBlock label, string placeholder)
    {
        button.Margin = new Thickness(0, 16, 0, 4);
        button.HorizontalAlignment = HorizontalAlignment.Left;
        label.Text = placeholder;
        panel.Children.Add(button);
        panel.Children.Add(label);
    }

    private async Task StartServer()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config || writerState is not string state)
        {
            return;
        }
        using var operation = new CancellationTokenSource();
        serverCancellation = operation;
        writerServing = true;
        serverStatus.Text = "配信を開始しています…";
        serverRtcRouteStatus.Text = "";
        UpdateControls();
        try
        {
            var rtc = Path.Combine(Path.GetDirectoryName(config)!, "rtc.json");
            var bridgeStarted = 0;
            var relayLimit = UserRelayLimitBytes;
            var status = await Task.Run(() => SyncCore.ServeWriter(config, state, operation.Token, address =>
            {
                Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (!closing) serverStatus.Text = $"配信中: {address}";
                }));
                if (File.Exists(rtc) && Interlocked.Exchange(ref bridgeStarted, 1) == 0)
                {
                    _ = Task.Run(() =>
                    {
                        var bridgeStatus = SyncCore.RunRtcBridge(rtc, relayLimit, operation.Token, phase =>
                            Dispatcher.BeginInvoke(new Action(() =>
                            {
                                if (!closing && writerServing)
                                {
                                    if (phase.StartsWith("route:") || phase == "relay-limit")
                                        serverRtcRouteStatus.Text = SyncCore.RtcStatusText(phase);
                                    else
                                        serverStatus.Text = $"配信中: {address} · {SyncCore.RtcStatusText(phase)}";
                                }
                            })));
                        if (bridgeStatus != 0 && bridgeStatus != 7 && !operation.IsCancellationRequested)
                            Dispatcher.BeginInvoke(new Action(() =>
                            {
                                if (!closing && writerServing) serverStatus.Text = $"配信中: {address} · WebRTC設定または接続の開始に失敗しました。";
                            }));
                    });
                }
            }));
            if (!closing)
            {
                serverStatus.Text = status == 7 ? "配信を停止しました。" :
                    $"配信を終了しました。{SyncCore.ErrorMessage(status)}";
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            serverStatus.Text = "配信処理を読み込めませんでした。";
        }
        finally
        {
            operation.Cancel();
            writerServing = false;
            serverCancellation = null;
            UpdateControls();
        }
    }

    private void StopServer()
    {
        serverCancellation?.Cancel();
        serverStatus.Text = "配信を停止しています…";
        UpdateControls();
    }

    private async Task ReviewRecoveredSource()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || writerSource is not string source) return;
        syncing = true;
        recoveredSourceReviewed = false;
        recoveredSourceStatus.Text = "復旧後の共有元を確認しています…";
        UpdateControls();
        try
        {
            var review = await Task.Run(() => SyncCore.RecoveredSourceCandidates(config, state, source));
            recoveredSourceList.ItemsSource = review.Status == 0
                ? review.Paths.Select(path => string.Join("/", path)).ToArray() : null;
            recoveredSourceReviewed = review.Status == 0;
            recoveredSourceStatus.Text = review.Status != 0 ? SyncCore.ErrorMessage(review.Status)
                : review.Paths.Length == 0 ? "履歴との違いはありません。変更操作を再開できます。"
                : $"確認が必要な項目 {review.Paths.Length} 件。削除前のファイルや、履歴にあるのに共有元から消えたファイルを確認してください。";
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            recoveredSourceList.ItemsSource = null;
            recoveredSourceStatus.Text = "復旧後の共有元を確認できませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task ResumeRecoveredSource()
    {
        if (closing || syncing || writerServing || !recoveredSourceReviewed || recoveredSourceList.Items.Count != 0
            || writerConfiguration is not string config || writerState is not string state
            || writerSource is not string source) return;
        syncing = true;
        recoveredSourceStatus.Text = "共有元を再確認しています…";
        UpdateControls();
        try
        {
            var status = await Task.Run(() => SyncCore.ResumeRecoveredSource(config, state, source));
            recoveredSourceStatus.Text = status == 0
                ? "履歴と共有元が一致しました。変更操作を再開できます。"
                : status == 9 ? "共有元が変わりました。もう一度、確認が必要な項目を読み込んでください。"
                : SyncCore.ErrorMessage(status);
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            recoveredSourceStatus.Text = "変更操作の再開処理を読み込めませんでした。";
        }
        finally
        {
            recoveredSourceReviewed = false;
            syncing = false;
            UpdateControls();
        }
    }

    private async Task ArchiveRecoveredSource()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || writerSource is not string source) return;
        var picker = new OpenFolderDialog { Title = "退避先の親フォルダーを選択" };
        if (picker.ShowDialog(this) != true) return;
        var output = Path.Combine(picker.FolderName,
            $"P2PSync-Recovery-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}");
        syncing = true;
        recoveredSourceStatus.Text = "共有元の差分を退避しています…";
        UpdateControls();
        try
        {
            var saved = await Task.Run(() => SyncCore.ArchiveRecoveredSource(config, state, source, output));
            recoveredSourceStatus.Text = saved.Status == 0 && saved.Report is { } report
                ? $"退避完了: ファイル {report.Files.Length} 件、共有元にない項目 {report.Missing.Length} 件。\n{output}\n共有元と変更停止状態は維持しています。"
                : $"退避できませんでした: {SyncCore.ErrorMessage(saved.Status)}\n出力先に不完全なフォルダーが残っていないか確認してください。";
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            recoveredSourceStatus.Text = "退避結果を読み込めませんでした。出力先を確認してください。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task VerifyRecoveredArchive()
    {
        if (closing || syncing || writerServing) return;
        var picker = new OpenFolderDialog { Title = "復旧後の退避フォルダー" };
        if (picker.ShowDialog(this) != true) return;
        syncing = true;
        recoveredSourceStatus.Text = "退避ファイルを検証しています…";
        UpdateControls();
        try
        {
            var checkedArchive = await Task.Run(() => SyncCore.VerifyRecoveredSourceArchive(picker.FolderName));
            recoveredSourceStatus.Text = checkedArchive.Status == 0 && checkedArchive.Report is { } report
                ? $"検証完了: ファイル {report.Files.Length} 件、元の共有元にない項目 {report.Missing.Length} 件。\n{picker.FolderName}"
                : $"退避物を検証できませんでした: {SyncCore.ErrorMessage(checkedArchive.Status)}";
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            recoveredSourceStatus.Text = "退避物の検証結果を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task PreviewRecoveredArchive()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state) return;
        var picker = new OpenFolderDialog { Title = "現在の履歴と照合する退避フォルダー" };
        if (picker.ShowDialog(this) != true) return;
        syncing = true;
        adoptionPreviewList.ItemsSource = null;
        adoptionDirectoryList.ItemsSource = null;
        adoptionPreviewArchive = null;
        recoveredSourceStatus.Text = "退避物を再検証して現在の履歴と照合しています…";
        UpdateControls();
        try
        {
            var checkedArchive = await Task.Run(() =>
                SyncCore.PreviewRecoveredSourceArchive(config, state, picker.FolderName));
            if (checkedArchive.Status == 0 && checkedArchive.Preview is { } preview)
            {
                adoptionPreviewArchive = picker.FolderName;
                adoptionPreviewList.ItemsSource = preview.Files;
                adoptionDirectoryList.ItemsSource = preview.Directories;
                recoveredSourceStatus.Text = $"照合結果: ファイル {preview.Files.Length} 件、フォルダー {preview.Directories.Length} 件、退避時に共有元になかった項目 {preview.Missing.Length} 件。\n"
                    + "削除・競合を確認するための表示です。ここでは同期履歴を変更しません。";
            }
            else
            {
                recoveredSourceStatus.Text = $"退避物を照合できませんでした: {SyncCore.ErrorMessage(checkedArchive.Status)}";
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            recoveredSourceStatus.Text = "退避物の照合結果を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task AdoptRecoveredArchiveFile()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || adoptionPreviewArchive is not string archive
            || adoptionPreviewList.SelectedItem is not SyncCore.AdoptionCandidate selected
            || selected.Status is not ("different" or "deleted_path" or "unmatched_path")) return;
        var path = string.Join('/', selected.Path);
        syncing = true;
        recoveredSourceStatus.Text = $"{path} の退避版を履歴に登録しています…";
        UpdateControls();
        try
        {
            var status = await Task.Run(() =>
                SyncCore.AdoptRecoveredSourceFile(config, state, archive, path));
            if (status == 0)
            {
                var refreshed = await Task.Run(() =>
                    SyncCore.PreviewRecoveredSourceArchive(config, state, archive));
                adoptionPreviewList.ItemsSource = refreshed.Status == 0 ? refreshed.Preview?.Files : null;
                adoptionDirectoryList.ItemsSource = refreshed.Status == 0 ? refreshed.Preview?.Directories : null;
                recoveredSourceStatus.Text = selected.Status == "unmatched_path"
                    ? $"{path} を新規ファイルとして登録しました。"
                    : $"{path} を署名付きの競合版として登録しました。遠隔の版と削除は残っています。競合一覧で確認してください。";
            }
            else
            {
                recoveredSourceStatus.Text = $"登録できませんでした: {SyncCore.ErrorMessage(status)}";
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            recoveredSourceStatus.Text = "競合版の登録処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task AdoptRecoveredArchiveDirectory()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || adoptionPreviewArchive is not string archive
            || adoptionDirectoryList.SelectedItem is not SyncCore.AdoptionDirectoryCandidate selected
            || selected.Status != "unmatched_path") return;
        var path = string.Join('/', selected.Path);
        syncing = true;
        recoveredSourceStatus.Text = $"{path} の退避フォルダーを履歴に登録しています…";
        UpdateControls();
        try
        {
            var status = await Task.Run(() =>
                SyncCore.AdoptRecoveredSourceDirectory(config, state, archive, path));
            if (status == 0)
            {
                var refreshed = await Task.Run(() =>
                    SyncCore.PreviewRecoveredSourceArchive(config, state, archive));
                adoptionPreviewList.ItemsSource = refreshed.Status == 0 ? refreshed.Preview?.Files : null;
                adoptionDirectoryList.ItemsSource = refreshed.Status == 0 ? refreshed.Preview?.Directories : null;
                recoveredSourceStatus.Text = $"{path} をフォルダーとして登録しました。";
            }
            else
            {
                recoveredSourceStatus.Text = $"フォルダーを登録できませんでした: {SyncCore.ErrorMessage(status)}";
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            recoveredSourceStatus.Text = "フォルダーの登録処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task RefreshWriterTree()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || writerSource is not string source)
        {
            return;
        }
        syncing = true;
        writerStatus.Text = "共有元を確認しています…";
        UpdateControls();
        try
        {
            var scan = await Task.Run(() => SyncCore.RefreshWriterTree(config, state, source));
            writerStatus.Text = scan.Status == 0
                ? $"共有元を登録・更新しました。ファイル {scan.Summary.Files} 件、フォルダー {scan.Summary.Directories} 件、対象外 {scan.Summary.Skipped} 件。見つからないファイルは削除しません。"
                : scan.Status == 2 ? "共有元に設定ファイルや状態フォルダーが含まれています。別のフォルダーを選択してください。"
                : SyncCore.ErrorMessage(scan.Status);
            if (scan.Status == 0)
            {
                ClearWriterProtection();
                writerHistoryList.ItemsSource = null;
                writerConflictList.ItemsSource = null;
                writerCandidateList.ItemsSource = null;
                historyStatus.Text = conflictStatus.Text = "";
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            writerStatus.Text = "共有元の登録・更新処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task LoadMissingFiles()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || writerSource is not string source)
        {
            return;
        }
        syncing = true;
        missingStatus.Text = "共有元と共有履歴を照合しています…";
        UpdateControls();
        try
        {
            var loaded = await Task.Run(() => SyncCore.MissingSourceFiles(config, state, source));
            missingList.ItemsSource = loaded.Status == 0 ? loaded.Files : null;
            missingStatus.Text = loaded.Status == 0
                ? $"削除候補 {loaded.Files.Length} 件。この端末が最後に変更したファイルのうち、親フォルダーを開けたものを表示します。"
                : SyncCore.ErrorMessage(loaded.Status);
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            missingList.ItemsSource = null;
            missingStatus.Text = "削除候補を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task DeleteMissingFile()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || writerSource is not string source
            || missingList.SelectedItem is not SyncCore.MissingSourceFile file)
        {
            return;
        }
        if (MessageBox.Show(this,
            $"{string.Join("/", file.Path)} の削除を他のピアへ同期します。\n共有元のファイルはこの操作では削除しません。現行版とファイル不在を再確認してから記録します。",
            "削除を同期", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        try
        {
            var status = await Task.Run(() => SyncCore.DeleteMissingSourceFile(config, state, source, file));
            if (status == 0)
            {
                ClearWriterProtection();
                writerHistoryList.ItemsSource = null;
                writerConflictList.ItemsSource = null;
                writerCandidateList.ItemsSource = null;
                missingStatus.Text = "削除を同期変更として記録しました。候補を再確認してください。";
            }
            else
            {
                missingList.ItemsSource = null;
                missingStatus.Text = status == 5
                    ? "候補の版または共有元の状態が変わりました。もう一度確認してください。"
                    : SyncCore.ErrorMessage(status);
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            missingStatus.Text = "削除処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task RelocateMissingFile()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state || writerSource is not string source
            || missingList.SelectedItem is not SyncCore.MissingSourceFile file)
        {
            return;
        }
        var picker = new OpenFileDialog
        {
            Title = "移動後のファイルを選択",
            InitialDirectory = source,
            CheckFileExists = true,
        };
        if (picker.ShowDialog(this) != true) return;
        var destination = picker.FileName;
        if (MessageBox.Show(this,
            $"{string.Join("/", file.Path)} の移動先を {destination} として同期します。\n元の名前が空いていることを確認し、選んだファイルの内容も同じ変更として記録します。",
            "移動を同期", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        try
        {
            var status = await Task.Run(() => SyncCore.RelocateMissingSourceFile(config, state, source, file, destination));
            if (status == 0)
            {
                ClearWriterProtection();
                writerHistoryList.ItemsSource = null;
                writerConflictList.ItemsSource = null;
                writerCandidateList.ItemsSource = null;
                missingStatus.Text = "同じファイルIDで移動を記録しました。候補を再確認してください。";
            }
            else
            {
                missingList.ItemsSource = null;
                missingStatus.Text = status == 5
                    ? "移動先の内容・共有上の空き名・候補の版を確認してください。候補を再読み込みできます。"
                    : SyncCore.ErrorMessage(status);
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            missingStatus.Text = "移動処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task LoadWriterProtection()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        try
        {
            var loaded = await Task.Run(() => SyncCore.WriterProtectedOriginals(config, state));
            if (loaded.Status == 0 && loaded.Report is not null)
            {
                writerOriginalList.ItemsSource = loaded.Report.Originals.Select(item => item.DisplayText()).ToArray();
                writerProtectionStatus.Text =
                    $"保護原本 {loaded.Report.Files} 件 ({loaded.Report.Bytes:N0} バイト)、未取得 {loaded.Report.Missing} 件";
            }
            else
            {
                writerOriginalList.ItemsSource = null;
                writerProtectionStatus.Text = SyncCore.ErrorMessage(loaded.Status);
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            writerOriginalList.ItemsSource = null;
            writerProtectionStatus.Text = "保護原本の一覧を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task CatchUpWriter()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config
            || writerState is not string state)
        {
            return;
        }
        syncing = true;
        using var operation = new CancellationTokenSource();
        catchUpCancellation = operation;
        writerStatus.Text = "他のピアから取得しています…";
        UpdateControls();
        try
        {
            var peers = Path.Combine(Path.GetDirectoryName(config)!, "direct.json");
            var fetched = await Task.Run(() => SyncCore.CatchUpWriter(config, state, peers, operation.Token));
            writerStatus.Text = fetched.Status == 0
                ? $"他のピアから変更 {fetched.EventsAdded} 件を取得しました。"
                : fetched.Status == 7 ? "取得を中断しました。次回は保存済みのデータを再利用します。"
                : SyncCore.ErrorMessage(fetched.Status);
            if (fetched.Status == 0)
            {
                ClearWriterProtection();
                writerHistoryList.ItemsSource = null;
                writerConflictList.ItemsSource = null;
                writerCandidateList.ItemsSource = null;
                historyStatus.Text = conflictStatus.Text = "";
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            writerStatus.Text = "ピアからの取得処理を読み込めませんでした。";
        }
        finally
        {
            catchUpCancellation = null;
            syncing = false;
            UpdateControls();
        }
    }

    private async Task RunSync(bool recovery = false)
    {
        if (closing || syncing || configuration is not string config || destination is not string root)
        {
            return;
        }
        syncing = true;
        using var operation = new CancellationTokenSource();
        cancellation = operation;
        UpdateControls();
        result.Text = recovery ? "履歴を復旧中…" : "同期中…";
        transferProgressText.Visibility = transferProgressBar.Visibility = Visibility.Collapsed;
        rtcRouteStatus.Text = "";
        var state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "P2PSync");
        using var bridgeStop = CancellationTokenSource.CreateLinkedTokenSource(operation.Token);
        try
        {
            var rtc = Path.Combine(Path.GetDirectoryName(config)!, "rtc.json");
            var relayLimit = UserRelayLimitBytes;
            if (File.Exists(rtc))
            {
                var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _ = Task.Run(() =>
                {
                    var status = SyncCore.RunRtcBridge(rtc, relayLimit, bridgeStop.Token, phase =>
                    {
                        if (phase == "ready") ready.TrySetResult();
                        if (phase == "failed") ready.TrySetException(new IOException("WebRTC 接続に失敗しました。"));
                        if (phase.StartsWith("route:") || phase == "relay-limit")
                            Dispatcher.BeginInvoke(new Action(() => rtcRouteStatus.Text = SyncCore.RtcStatusText(phase)));
                    });
                    ready.TrySetException(new IOException($"WebRTC 接続が終了しました: {status}"));
                });
                var completed = await Task.WhenAny(ready.Task, Task.Delay(TimeSpan.FromSeconds(20), operation.Token));
                if (completed != ready.Task) throw new IOException("WebRTC 接続がタイムアウトしました。");
                await ready.Task;
            }
            if (recovery)
            {
                var restored = await Task.Run(() => SyncCore.RecoverReceiver(config, state, root, operation.Token));
                bridgeStop.Cancel();
                result.Text = restored.Status == 0
                    ? $"履歴 {restored.EventsAdded} 件を復旧しました。保存先のファイルは変更していません。続けて通常の同期を実行できます。"
                    : SyncCore.ErrorMessage(restored.Status);
                return;
            }
            var pull = await Task.Run(() => SyncCore.Pull(config, state, root, operation.Token,
                (present, total) => Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (closing || !syncing || operation.IsCancellationRequested) return;
                    transferProgressText.Text = $"ファイルを受信中: {present:N0} / {total:N0} バイト";
                    transferProgressBar.Value = total == 0 ? 100 : Math.Min(100, 100.0 * present / total);
                    transferProgressText.Visibility = transferProgressBar.Visibility = Visibility.Visible;
                }))));
            bridgeStop.Cancel();
            result.Text = pull.Status == 0
                ? $"イベント {pull.Summary.EventsAdded} 件、新規 {pull.Summary.FilesPublished} 件、更新 {pull.Summary.FilesUpdated} 件、削除 {pull.Summary.FilesRemoved} 件、変更なし {pull.Summary.FilesPresent} 件、保留 {pull.Summary.FilesBlocked} 件\n保護原本 {pull.Summary.ProtectedFiles} 件 ({pull.Summary.ProtectedBytes:N0} バイト)、未取得 {pull.Summary.ProtectedMissing} 件\n履歴の保存容量 {pull.HistoryBytes:N0} バイト、未取得 {pull.HistoryMissing} 件"
                : SyncCore.ErrorMessage(pull.Status);
            if (pull.Status == 0)
            {
                originalList.ItemsSource = pull.Originals.Select(original => original.DisplayText()).ToArray();
                originals.Visibility = pull.Originals.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
                conflictList.ItemsSource = pull.Conflicts.Select(conflict => string.Join("\n\n", conflict.Versions.Select(version =>
                    $"{version.Name ?? "削除"} · {version.Peer[..12]} / {version.Sequence}\n" +
                    (version.Kind == "deleted" ? "削除候補" :
                     version.Kind == "directory" ? "フォルダー" :
                     version.Bytes is ulong bytes ? $"{bytes:N0} バイト" : "本体未取得")))).ToArray();
                conflicts.Visibility = pull.Conflicts.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
                historyList.ItemsSource = pull.History.Select(entry =>
                    $"{(entry.Path is null ? "パス不明" : string.Join("/", entry.Path))}\n" +
                    $"{entry.Content.Length:N0} バイト · {DateTimeOffset.FromUnixTimeSeconds(entry.ArchivedAt).ToLocalTime():g}").ToArray();
                history.Visibility = pull.History.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            }
        }
        catch (JsonException)
        {
            result.Text = "保護原本の一覧を読み込めませんでした。";
        }
        catch (IOException error)
        {
            result.Text = error.Message;
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            result.Text = "対応する Rust ライブラリを読み込めませんでした。";
        }
        finally
        {
            bridgeStop.Cancel();
            syncing = false;
            cancellation = null;
            transferProgressText.Visibility = transferProgressBar.Visibility = Visibility.Collapsed;
            UpdateControls();
        }
    }

    private async Task ReviewReceiverRejoin(ReceiverRejoinAction action)
    {
        if (closing || syncing || joining || configuration is not string config || destination is not string root)
            return;
        string? output = null;
        if (action == ReceiverRejoinAction.Archive)
        {
            var picker = new OpenFolderDialog { Title = "旧DBと同期先の退避先フォルダー" };
            if (picker.ShowDialog(this) != true) return;
            output = Path.Combine(picker.FolderName, $"P2PSync-Receiver-Backup-{Guid.NewGuid():N}");
        }
        autoSync.IsChecked = false;
        syncing = reviewingReceiver = true;
        UpdateControls();
        result.Text = action switch
        {
            ReceiverRejoinAction.Archive => "旧DBと同期先を退避中…",
            ReceiverRejoinAction.Stage => "署名済み復帰データを取得・検証中…",
            _ => "署名済み復帰基準と同期先を照合中…",
        };
        rtcRouteStatus.Text = "";
        var state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "P2PSync");
        using var bridgeStop = new CancellationTokenSource();
        try
        {
            var rtc = Path.Combine(Path.GetDirectoryName(config)!, "rtc.json");
            var relayLimit = UserRelayLimitBytes;
            if (File.Exists(rtc))
            {
                var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _ = Task.Run(() =>
                {
                    var status = SyncCore.RunRtcBridge(rtc, relayLimit, bridgeStop.Token, phase =>
                    {
                        if (phase == "ready") ready.TrySetResult();
                        if (phase == "failed") ready.TrySetException(new IOException("WebRTC 接続に失敗しました。"));
                        if (phase.StartsWith("route:") || phase == "relay-limit")
                            Dispatcher.BeginInvoke(new Action(() => rtcRouteStatus.Text = SyncCore.RtcStatusText(phase)));
                    });
                    ready.TrySetException(new IOException($"WebRTC 接続が終了しました: {status}"));
                });
                if (await Task.WhenAny(ready.Task, Task.Delay(TimeSpan.FromSeconds(20))) != ready.Task)
                    throw new IOException("WebRTC 接続がタイムアウトしました。");
                await ready.Task;
            }
            if (action == ReceiverRejoinAction.Archive)
            {
                var backup = output!;
                var status = await Task.Run(() => SyncCore.ArchiveReceiverRejoin(config, state, root, backup));
                if (status == 0)
                {
                    receiverRejoinArchive = backup;
                    receiverRejoinPreparedDestination = receiverRejoinPreparedState = null;
                    SavePreferences();
                }
                result.Text = status == 0
                    ? $"旧DBと同期先を退避しました。保存先: {backup}\n現在の同期先は切り替えていません。"
                    : $"退避を完了できませんでした。{SyncCore.ErrorMessage(status)} 不完全なフォルダーが退避先に残る場合があります。";
            }
            else if (action == ReceiverRejoinAction.Stage)
            {
                if (receiverRejoinArchive is not string backup || !Directory.Exists(backup))
                {
                    result.Text = "先に旧DBと同期先を退避してください。";
                    return;
                }
                var stagedDb = backup + ".staged.db";
                var stagedFiles = backup + ".staged-files";
                var (status, staged) = await Task.Run(() => SyncCore.StageReceiverRejoin(
                    config, state, root, backup, stagedDb, stagedFiles));
                if (status == 0)
                {
                    receiverRejoinPreparedDestination = receiverRejoinPreparedState = null;
                    SavePreferences();
                }
                result.Text = status == 0 && staged is not null
                    ? $"復帰用データ {staged.Files} 件（{staged.Bytes:N0} バイト）を検証しました。取得先: {stagedFiles}\n現在の同期先は切り替えていません。"
                    : $"復帰用データを検証できませんでした。{SyncCore.ErrorMessage(status)} 旧データと取得済みの一部は残ります。";
            }
            else
            {
                var (status, preview) = await Task.Run(() => SyncCore.PreviewReceiverRejoin(config, state, root));
                if (status != 0 || preview is null)
                {
                    result.Text = $"復帰基準を確認できませんでした。{SyncCore.ErrorMessage(status)}";
                    return;
                }
                var paths = preview.DifferingPaths.Take(5).Select(path => string.Join("/", path));
                var sample = preview.DifferingPaths.Length == 0 ? "" : "\n差分の例: " + string.Join("、", paths);
                result.Text = $"署名済みの復帰基準を確認しました。同期先との差分 {preview.DifferingPaths.Length} 件、基準より後のローカル履歴 {preview.LocalLaterEvents} 件。{sample}\n現在の同期先は切り替えていません。";
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException
            or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or JsonException)
        {
            result.Text = "復帰前の確認・退避に失敗しました。接続先、設定と保存領域を確認してください。";
        }
        finally
        {
            bridgeStop.Cancel();
            syncing = reviewingReceiver = false;
            UpdateControls();
        }
    }

    private async Task PrepareReceiverRejoin()
    {
        if (closing || syncing || joining || writerServing || configuration is not string config
            || destination is not string root || receiverRejoinArchive is not string archive)
            return;
        autoSync.IsChecked = false;
        syncing = reviewingReceiver = true;
        UpdateControls();
        result.Text = "復帰先のファイルとDBを別フォルダーへ準備中…";
        var state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "P2PSync");
        try
        {
            var (status, prepared) = await Task.Run(() => SyncCore.PrepareReceiverRejoin(
                config, state, root, archive, archive + ".staged.db", archive + ".staged-files"));
            if (status != 0 || prepared is null)
            {
                result.Text = $"復帰先を準備できませんでした。{SyncCore.ErrorMessage(status)} 現在の同期先は変更していません。";
                return;
            }
            receiverRejoinPreparedDestination = prepared.PreparedDestination;
            receiverRejoinPreparedState = prepared.PreparedState;
            SavePreferences();
            result.Text = "検証済みの復帰先を準備しました。旧データと現在の同期先は残っています。内容を確認してから「復帰先に切り替える」を押してください。";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException
            or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or JsonException)
        {
            result.Text = "復帰先の準備に失敗しました。設定、旧データと空き容量を確認してください。現在の同期先は変更していません。";
        }
        finally
        {
            syncing = reviewingReceiver = false;
            UpdateControls();
        }
    }

    private async Task SwitchReceiverRejoin(bool resume)
    {
        if (closing || syncing || joining || writerServing || configuration is not string config
            || destination is not string root)
            return;
        if (!resume && (receiverRejoinArchive is null || receiverRejoinPreparedDestination is null
                        || receiverRejoinPreparedState is null))
            return;
        autoSync.IsChecked = false;
        syncing = reviewingReceiver = true;
        UpdateControls();
        result.Text = resume ? "中断した復帰を検証して再開中…" : "旧データを残して復帰先へ切り替え中…";
        var state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "P2PSync");
        try
        {
            var archive = receiverRejoinArchive;
            var preparedDestination = receiverRejoinPreparedDestination;
            var preparedState = receiverRejoinPreparedState;
            var (status, switched) = await Task.Run(() => resume
                ? SyncCore.ResumeReceiverRejoin(config, state)
                : SyncCore.ActivateReceiverRejoin(config, state, root, archive!, archive! + ".staged.db",
                    archive + ".staged-files", preparedDestination!, preparedState!));
            if (status != 0 || switched is null)
            {
                result.Text = $"復帰先へ切り替えられませんでした。{SyncCore.ErrorMessage(status)} 中断途中なら「中断した復帰を再開」を使ってください。旧データは削除していません。";
                return;
            }
            receiverRejoinArchive = receiverRejoinPreparedDestination = receiverRejoinPreparedState = null;
            SavePreferences();
            result.Text = $"復帰先への切り替えが完了しました。旧同期先: {switched.OldDestination}\n旧DB: {switched.OldState}\n旧データを確認してから通常の同期を再開できます。";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException
            or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or JsonException)
        {
            result.Text = "復帰先への切り替えを完了できませんでした。中断途中なら「中断した復帰を再開」を使ってください。旧データは削除していません。";
        }
        finally
        {
            syncing = reviewingReceiver = false;
            UpdateControls();
        }
    }

    private async Task LoadWriterHistory()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config || writerState is not string state)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        try
        {
            var loaded = await Task.Run(() => SyncCore.WriterHistory(config, state));
            if (loaded.Status == 0)
            {
                writerHistoryList.ItemsSource = loaded.Entries;
                historyStatus.Text = $"書き込みピアの履歴 {loaded.Entries.Length} 件を読み込みました。";
            }
            else
            {
                writerHistoryList.ItemsSource = null;
                historyStatus.Text = SyncCore.ErrorMessage(loaded.Status);
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            historyStatus.Text = "書き込みピアの履歴を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task InspectIsolatedArchive()
    {
        if (closing || syncing || writerConfiguration is not string config) return;
        var picker = new OpenFolderDialog { Title = "旧世代の退避フォルダー" };
        if (picker.ShowDialog(this) != true) return;
        syncing = true;
        isolatedList.ItemsSource = null;
        isolatedStatus.Text = "退避データを検証しています…";
        UpdateControls();
        try
        {
            var loaded = await Task.Run(() => SyncCore.VerifyIsolatedArchive(config, picker.FolderName));
            if (loaded.Status == 0 && loaded.Report is { } report)
            {
                isolatedList.ItemsSource = report.Events.Select(entry =>
                    entry.ContentSha256 is string hash && report.MissingBlobs.Contains(hash)
                        ? $"{entry}\n本体が欠けています"
                        : entry.ToString()).ToArray();
                isolatedStatus.Text = $"旧世代の編集 {report.Events.Length} 件、確認できた本体 {report.CopiedBlobs} 件、欠落 {report.MissingBlobs.Length} 件。\n" +
                    "表示のみです。新世代への採用は自動で行いません。";
            }
            else
            {
                isolatedStatus.Text = SyncCore.ErrorMessage(loaded.Status);
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            isolatedStatus.Text = "退避データを確認できませんでした。設定とファイルを確認してください。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task RestoreWriterHistory()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config || writerState is not string state
            || writerHistoryList.SelectedItem is not SyncCore.WriterHistoryEntry entry
            || entry.CurrentHeads.Length != 1)
        {
            return;
        }
        var name = entry.Path is null ? "パス不明" : string.Join("/", entry.Path);
        if (MessageBox.Show(this,
            $"{name} の履歴を新しい同期変更として復元します。\n現在の版が変わっていれば復元は拒否されます。\n共有元フォルダーにはファイルを書き戻しません。",
            "履歴の復元", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        try
        {
            var status = await Task.Run(() => SyncCore.RestoreWriterHistory(config, state, entry.Archive, entry.CurrentHeads[0]));
            historyStatus.Text = status == 0
                ? "履歴を新しい同期変更として復元しました。共有元フォルダーにはファイルを書き戻していません。"
                : SyncCore.ErrorMessage(status);
            if (status == 0) ClearWriterProtection();
            writerHistoryList.ItemsSource = null;
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            historyStatus.Text = "復元処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task DeleteWriterHistory(bool all)
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config || writerState is not string state)
        {
            return;
        }
        var selected = all
            ? (writerHistoryList.ItemsSource as SyncCore.WriterHistoryEntry[] ?? [])
            : writerHistoryList.SelectedItem is SyncCore.WriterHistoryEntry entry ? [entry] : [];
        if (selected.Length == 0 || MessageBox.Show(this,
            $"履歴 {selected.Length} 件を削除します。復元には使えなくなります。\n未同期ピアのために保護中の原本は残ります。",
            "履歴の削除", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        var deleted = 0;
        try
        {
            var status = 0;
            foreach (var batch in selected.Chunk(64))
            {
                status = await Task.Run(() => SyncCore.DeleteWriterHistory(config, state, batch));
                if (status != 0) break;
                deleted += batch.Length;
            }
            if (status == 0)
            {
                ClearWriterProtection();
                writerHistoryList.ItemsSource = null;
                historyStatus.Text = $"履歴 {deleted} 件を削除しました。保護中の原本は保持されます。履歴を再読み込みしてください。";
            }
            else
            {
                writerHistoryList.ItemsSource = null;
                historyStatus.Text = deleted > 0
                    ? $"履歴 {deleted} 件を削除しました。残りは削除できませんでした。履歴を再読み込みしてください。"
                    : status == 5 ? "履歴が変更されました。再読み込みして選び直してください。" : SyncCore.ErrorMessage(status);
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            writerHistoryList.ItemsSource = null;
            historyStatus.Text = deleted > 0
                ? $"履歴 {deleted} 件を削除しました。残りは削除できませんでした。履歴を再読み込みしてください。"
                : "履歴の削除処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task LoadWriterConflicts()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config || writerState is not string state)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        try
        {
            var loaded = await Task.Run(() => SyncCore.WriterConflicts(config, state));
            if (loaded.Status == 0)
            {
                writerConflictList.ItemsSource = loaded.Entries;
                writerCandidateList.ItemsSource = null;
                conflictStatus.Text = $"書き込みピアの未解決の競合 {loaded.Entries.Length} 件を読み込みました。";
            }
            else
            {
                writerConflictList.ItemsSource = null;
                writerCandidateList.ItemsSource = null;
                conflictStatus.Text = SyncCore.ErrorMessage(loaded.Status);
            }
        }
        catch (Exception error) when (error is JsonException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            conflictStatus.Text = "書き込みピアの競合を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }

    private async Task ResolveWriterConflict()
    {
        if (closing || syncing || writerServing || writerConfiguration is not string config || writerState is not string state
            || writerConflictList.SelectedItem is not SyncCore.WriterConflict conflict
            || writerCandidateList.SelectedItem is not SyncCore.WriterConflictVersion choice
            || conflict.Versions.Length < 2 || conflict.Versions.Any(version => version.Kind == "directory")
            || !conflict.Versions.Contains(choice))
        {
            return;
        }
        if (MessageBox.Show(this,
            $"{choice} を採用します。表示された {conflict.Versions.Length} 件の候補が変わっていれば解決は拒否されます。",
            "競合の解決", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }
        syncing = true;
        UpdateControls();
        try
        {
            var status = await Task.Run(() => SyncCore.ResolveWriterConflict(config, state,
                choice.Id, conflict.Versions.Select(version => version.Id).ToArray()));
            conflictStatus.Text = status == 0 ? "選択した版を採用する同期変更を記録しました。" :
                status == 5 ? "競合候補が変わったか、採用版の本体を確認できません。競合を読み直してください。" : SyncCore.ErrorMessage(status);
            writerConflictList.ItemsSource = null;
            writerCandidateList.ItemsSource = null;
            if (status == 0)
            {
                ClearWriterProtection();
                writerHistoryList.ItemsSource = null;
                historyStatus.Text = "";
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            conflictStatus.Text = "競合解決処理を読み込めませんでした。";
        }
        finally
        {
            syncing = false;
            UpdateControls();
        }
    }
}

internal static class SyncCore
{
    internal sealed record CreatedShare(
        [property: JsonPropertyName("share")] string Share,
        [property: JsonPropertyName("peer")] string Peer,
        [property: JsonPropertyName("authority")] string Authority,
        [property: JsonPropertyName("display_name")] string DisplayName,
        [property: JsonPropertyName("server_configuration")] string ServerConfiguration);

    internal static (int Status, CreatedShare? Share) CreateShare(string output, string displayName)
    {
        var outputBytes = Encoding.UTF8.GetBytes(output);
        var nameBytes = Encoding.UTF8.GetBytes(displayName);
        byte[]? json = null;
        int status = CreateShareNative(outputBytes, (nuint)outputBytes.Length,
            nameBytes, (nuint)nameBytes.Length,
            (_, data, length) =>
            {
                if (length > 4096) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<CreatedShare>(json));
    }

    internal sealed record IssuedJoinKey(
        [property: JsonPropertyName("key")] string Key,
        [property: JsonPropertyName("room")] string Room);

    internal sealed record StartedJoin(
        [property: JsonPropertyName("share")] string Share,
        [property: JsonPropertyName("peer")] string Peer,
        [property: JsonPropertyName("role")] string Role);

    internal sealed record JoinedShare(
        [property: JsonPropertyName("share")] string Share,
        [property: JsonPropertyName("peer")] string Peer,
        [property: JsonPropertyName("role")] string Role,
        [property: JsonPropertyName("direct_configuration")] string DirectConfiguration,
        [property: JsonPropertyName("server_configuration")] string ServerConfiguration);

    internal sealed record JoinReady(
        [property: JsonPropertyName("ready")] bool Ready,
        [property: JsonPropertyName("missing")] string[] Missing,
        [property: JsonPropertyName("received")] string[] Received,
        [property: JsonPropertyName("existing")] string[] Existing);

    internal sealed record StagedExistingJoin(
        [property: JsonPropertyName("server_configuration")] string ServerConfiguration,
        [property: JsonPropertyName("direct_configuration")] string DirectConfiguration,
        [property: JsonPropertyName("generation")] ulong Generation,
        [property: JsonPropertyName("activated")] bool Activated);

    internal sealed record PeerEntry(
        [property: JsonPropertyName("peer")] string Peer,
        [property: JsonPropertyName("display_name")] string DisplayName,
        [property: JsonPropertyName("label")] string Label,
        [property: JsonPropertyName("role")] string Role,
        [property: JsonPropertyName("local")] bool Local,
        [property: JsonPropertyName("connected")] bool? Connected,
        [property: JsonPropertyName("last_sync")] PeerLastSync? LastSync,
        [property: JsonPropertyName("last_pull")] PeerLastSync? LastPull);

    internal sealed record PeerLastSync(
        [property: JsonPropertyName("at_unix")] long AtUnix,
        [property: JsonPropertyName("succeeded")] bool Succeeded);

    internal sealed record PeerList(
        [property: JsonPropertyName("share")] string Share,
        [property: JsonPropertyName("generation")] ulong Generation,
        [property: JsonPropertyName("peers")] PeerEntry[] Peers);

    private static (int Status, T? Value) JoinResult<T>(Func<OriginalsCallback, int> invoke)
    {
        byte[]? json = null;
        int status = invoke((_, data, length) =>
        {
            if (length > 64 * 1024) return;
            json = new byte[(int)length];
            Marshal.Copy(data, json, 0, json.Length);
        });
        return status != 0 || json is null ? (status == 0 ? 6 : status, default) :
            (0, JsonSerializer.Deserialize<T>(json));
    }

    internal static (int Status, IssuedJoinKey? Key) IssueJoinKey(string config, bool writer)
    {
        var bytes = Encoding.UTF8.GetBytes(config);
        return JoinResult<IssuedJoinKey>(callback => JoinIssueNative(bytes, (nuint)bytes.Length,
            writer ? (byte)1 : (byte)0, 60 * 60, callback, IntPtr.Zero));
    }

    internal static int AbandonUnpreparedJoin(string config, string room)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(room);
        return JoinAbandonUnpreparedNative(a, (nuint)a.Length, b, (nuint)b.Length);
    }

    internal static (int Status, StartedJoin? Join) BeginJoin(string key, string name, string output)
    {
        var keyBytes = Encoding.UTF8.GetBytes(key);
        var nameBytes = Encoding.UTF8.GetBytes(name);
        var outputBytes = Encoding.UTF8.GetBytes(output);
        return JoinResult<StartedJoin>(callback => JoinBeginNative(
            keyBytes, (nuint)keyBytes.Length, nameBytes, (nuint)nameBytes.Length,
            outputBytes, (nuint)outputBytes.Length, callback, IntPtr.Zero));
    }

    internal static int FetchJoin(string draft, string output, CancellationToken cancellation,
        Action<string> status)
    {
        var draftBytes = Encoding.UTF8.GetBytes(draft);
        var outputBytes = Encoding.UTF8.GetBytes(output);
        return JoinFetchNative(draftBytes, (nuint)draftBytes.Length,
            outputBytes, (nuint)outputBytes.Length,
            (_, data, length) =>
            {
                if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? "");
            }, _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static (int Status, JoinedShare? Share) AcceptJoin(string draft, string package, string output)
    {
        var draftBytes = Encoding.UTF8.GetBytes(draft);
        var packageBytes = Encoding.UTF8.GetBytes(package);
        var outputBytes = Encoding.UTF8.GetBytes(output);
        return JoinResult<JoinedShare>(callback => JoinAcceptNative(draftBytes, (nuint)draftBytes.Length,
            packageBytes, (nuint)packageBytes.Length, outputBytes, (nuint)outputBytes.Length,
            callback, IntPtr.Zero));
    }

    internal static (int Status, PeerList? Peers) ListPeers(string configuration)
    {
        var bytes = Encoding.UTF8.GetBytes(configuration);
        return JoinResult<PeerList>(callback => JoinPeersNative(bytes, (nuint)bytes.Length,
            callback, IntPtr.Zero));
    }

    internal static int SetLocalPeerName(string configuration, string peer, string name)
    {
        var configBytes = Encoding.UTF8.GetBytes(configuration);
        var peerBytes = Encoding.UTF8.GetBytes(peer);
        var nameBytes = Encoding.UTF8.GetBytes(name);
        return JoinSetLocalNameNative(configBytes, (nuint)configBytes.Length,
            peerBytes, (nuint)peerBytes.Length, nameBytes, (nuint)nameBytes.Length);
    }

    internal static (int Status, StagedExistingJoin? Staged) FetchExistingJoin(
        string configuration, string state, string output,
        CancellationToken cancellation, Action<string> status)
    {
        var a = Encoding.UTF8.GetBytes(configuration);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(output);
        byte[]? json = null;
        var result = JoinFetchExistingNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length,
            (_, data, length) => { if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? ""); },
            _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0,
            (_, data, length) =>
            {
                if (length > 64 * 1024) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return result != 0 || json is null ? (result == 0 ? 6 : result, null) :
            (0, JsonSerializer.Deserialize<StagedExistingJoin>(json));
    }

    internal static int ApplyExistingJoin(string previous, string staged, string state,
        CancellationToken cancellation, Action<string> status)
    {
        var a = Encoding.UTF8.GetBytes(previous);
        var b = Encoding.UTF8.GetBytes(staged);
        var c = Encoding.UTF8.GetBytes(state);
        return JoinApplyExistingNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length,
            (_, data, length) => { if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? ""); },
            _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static int ServeJoin(string config, string state, string room,
        CancellationToken cancellation, Action<string> status)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var roomBytes = Encoding.UTF8.GetBytes(room);
        return JoinServeNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, roomBytes, (nuint)roomBytes.Length,
            (_, data, length) =>
            {
                if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? "");
            }, _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static (int Status, JoinReady? Readiness) JoinReadiness(string config, string state, string room)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var roomBytes = Encoding.UTF8.GetBytes(room);
        return JoinResult<JoinReady>(callback => JoinReadinessNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, roomBytes, (nuint)roomBytes.Length,
            callback, IntPtr.Zero));
    }

    internal static (int Status, JoinReady? Readiness) RevocationReadiness(
        string config, string state, string removedPeer)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(removedPeer);
        return JoinResult<JoinReady>(callback => RevokeReadinessNative(a, (nuint)a.Length,
            b, (nuint)b.Length, c, (nuint)c.Length, callback, IntPtr.Zero));
    }

    internal static (int Status, string? Configuration) ActivateRevocation(
        string config, string state, string removedPeer)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(removedPeer);
        return JoinResult<string>(callback => RevokeActivateNative(a, (nuint)a.Length,
            b, (nuint)b.Length, c, (nuint)c.Length, callback, IntPtr.Zero));
    }

    internal static int ServeRevocation(string config, string state, string removedPeer,
        string peer, CancellationToken cancellation, Action<string> status)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(removedPeer);
        var d = Encoding.UTF8.GetBytes(peer);
        return RevokeServeExistingNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length, d, (nuint)d.Length,
            (_, data, length) => { if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? ""); },
            _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static int ServeExistingJoin(string config, string state, string room, string peer,
        CancellationToken cancellation, Action<string> status)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var roomBytes = Encoding.UTF8.GetBytes(room);
        var peerBytes = Encoding.UTF8.GetBytes(peer);
        return JoinServeExistingNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, roomBytes, (nuint)roomBytes.Length,
            peerBytes, (nuint)peerBytes.Length,
            (_, data, length) =>
            {
                if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? "");
            }, _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static int NotifyExistingJoin(string config, string state, string peer,
        CancellationToken cancellation, Action<string> status)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var peerBytes = Encoding.UTF8.GetBytes(peer);
        return JoinNotifyExistingNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, peerBytes, (nuint)peerBytes.Length,
            (_, data, length) =>
            {
                if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? "");
            }, _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static int ServeJoinActivation(string previous, string current, string state,
        string room, CancellationToken cancellation, Action<string> status)
    {
        var a = Encoding.UTF8.GetBytes(previous);
        var b = Encoding.UTF8.GetBytes(current);
        var c = Encoding.UTF8.GetBytes(state);
        var d = Encoding.UTF8.GetBytes(room);
        return JoinServeActivationNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length, d, (nuint)d.Length,
            (_, data, length) => { if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? ""); },
            _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static int ConfirmJoinActivation(string draft, string joined, string state,
        CancellationToken cancellation, Action<string> status)
    {
        var a = Encoding.UTF8.GetBytes(draft);
        var b = Encoding.UTF8.GetBytes(joined);
        var c = Encoding.UTF8.GetBytes(state);
        return JoinConfirmActivationNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length,
            (_, data, length) => { if (length <= 1024) status(Marshal.PtrToStringUTF8(data, (int)length) ?? ""); },
            _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static (int Status, string? Configuration) ActivateJoin(string config, string state, string room)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var roomBytes = Encoding.UTF8.GetBytes(room);
        return JoinResult<string>(callback => JoinActivateNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, roomBytes, (nuint)roomBytes.Length,
            callback, IntPtr.Zero));
    }

    internal static (int Status, ulong EventsAdded) RecoverReceiver(
        string config, string state, string destination, CancellationToken cancellation)
    {
        byte[] configBytes = Encoding.UTF8.GetBytes(config);
        byte[] stateBytes = Encoding.UTF8.GetBytes(state);
        byte[] destinationBytes = Encoding.UTF8.GetBytes(destination);
        int status = RecoverReceiverNative(
            configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length,
            destinationBytes, (nuint)destinationBytes.Length,
            out ulong added,
            _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0,
            IntPtr.Zero);
        return (status, added);
    }

    internal sealed record ReceiverRejoinPreview(
        [property: JsonPropertyName("local_frontier_peers")] int LocalFrontierPeers,
        [property: JsonPropertyName("baseline_frontier_peers")] int BaselineFrontierPeers,
        [property: JsonPropertyName("local_later_events")] int LocalLaterEvents,
        [property: JsonPropertyName("differing_paths")] string[][] DifferingPaths,
        [property: JsonPropertyName("local_prefix_verified")] bool LocalPrefixVerified);

    internal static (int Status, ReceiverRejoinPreview? Preview) PreviewReceiverRejoin(
        string config, string state, string destination)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(destination);
        byte[]? json = null;
        var status = PreviewReceiverRejoinNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length, (_, data, length) =>
            {
                if (length > 8 * 1024 * 1024) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<ReceiverRejoinPreview>(json));
    }

    internal static int ArchiveReceiverRejoin(string config, string state, string destination, string output)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(destination);
        var d = Encoding.UTF8.GetBytes(output);
        return ArchiveReceiverRejoinNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length, d, (nuint)d.Length);
    }

    internal sealed record StagedReceiverRejoin(
        [property: JsonPropertyName("files")] int Files,
        [property: JsonPropertyName("bytes")] ulong Bytes);

    internal static (int Status, StagedReceiverRejoin? Staged) StageReceiverRejoin(
        string config, string state, string destination, string archive,
        string stagedDb, string stagedFiles)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(destination);
        var d = Encoding.UTF8.GetBytes(archive);
        var e = Encoding.UTF8.GetBytes(stagedDb);
        var f = Encoding.UTF8.GetBytes(stagedFiles);
        byte[]? json = null;
        var status = StageReceiverRejoinNative(a, (nuint)a.Length, b, (nuint)b.Length,
            c, (nuint)c.Length, d, (nuint)d.Length, e, (nuint)e.Length,
            f, (nuint)f.Length, (_, data, length) =>
            {
                if (length > 4096) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<StagedReceiverRejoin>(json));
    }

    internal sealed record PreparedReceiverRejoin(
        [property: JsonPropertyName("prepared_destination")] string PreparedDestination,
        [property: JsonPropertyName("prepared_state")] string PreparedState);

    internal sealed record ReceiverSwitchResult(
        [property: JsonPropertyName("old_destination")] string OldDestination,
        [property: JsonPropertyName("old_state")] string OldState);

    private static (int Status, T? Value) ReceiverRejoinResult<T>(Func<OriginalsCallback, int> invoke)
    {
        byte[]? json = null;
        var status = invoke((_, data, length) =>
        {
            if (length > 128 * 1024) return;
            json = new byte[(int)length];
            Marshal.Copy(data, json, 0, json.Length);
        });
        return status != 0 || json is null ? (status == 0 ? 6 : status, default) :
            (0, JsonSerializer.Deserialize<T>(json));
    }

    internal static (int Status, PreparedReceiverRejoin? Prepared) PrepareReceiverRejoin(
        string config, string state, string destination, string archive,
        string stagedDb, string stagedFiles)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(destination);
        var d = Encoding.UTF8.GetBytes(archive);
        var e = Encoding.UTF8.GetBytes(stagedDb);
        var f = Encoding.UTF8.GetBytes(stagedFiles);
        return ReceiverRejoinResult<PreparedReceiverRejoin>(callback =>
            PrepareReceiverRejoinNative(a, (nuint)a.Length, b, (nuint)b.Length,
                c, (nuint)c.Length, d, (nuint)d.Length, e, (nuint)e.Length,
                f, (nuint)f.Length, callback, IntPtr.Zero));
    }

    internal static (int Status, ReceiverSwitchResult? Switched) ActivateReceiverRejoin(
        string config, string state, string destination, string archive, string stagedDb,
        string stagedFiles, string preparedDestination, string preparedState)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        var c = Encoding.UTF8.GetBytes(destination);
        var d = Encoding.UTF8.GetBytes(archive);
        var e = Encoding.UTF8.GetBytes(stagedDb);
        var f = Encoding.UTF8.GetBytes(stagedFiles);
        var g = Encoding.UTF8.GetBytes(preparedDestination);
        var h = Encoding.UTF8.GetBytes(preparedState);
        return ReceiverRejoinResult<ReceiverSwitchResult>(callback =>
            ActivateReceiverRejoinNative(a, (nuint)a.Length, b, (nuint)b.Length,
                c, (nuint)c.Length, d, (nuint)d.Length, e, (nuint)e.Length,
                f, (nuint)f.Length, g, (nuint)g.Length, h, (nuint)h.Length,
                callback, IntPtr.Zero));
    }

    internal static (int Status, ReceiverSwitchResult? Switched) ResumeReceiverRejoin(
        string config, string state)
    {
        var a = Encoding.UTF8.GetBytes(config);
        var b = Encoding.UTF8.GetBytes(state);
        return ReceiverRejoinResult<ReceiverSwitchResult>(callback =>
            ResumeReceiverRejoinNative(a, (nuint)a.Length, b, (nuint)b.Length,
                callback, IntPtr.Zero));
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PullSummary
    {
        public ulong EventsAdded;
        public ulong FilesPublished;
        public ulong FilesPresent;
        public ulong FilesBlocked;
        public ulong FilesUpdated;
        public ulong FilesRemoved;
        public ulong ProtectedFiles;
        public ulong ProtectedBytes;
        public ulong ProtectedMissing;
    }

    internal sealed record WaitingPeer(
        [property: JsonPropertyName("peer")] string Peer,
        [property: JsonPropertyName("state")] string State);

    internal sealed record ProtectedOriginal(
        [property: JsonPropertyName("names")] string[] Names,
        [property: JsonPropertyName("bytes")] ulong? Bytes,
        [property: JsonPropertyName("conflict")] bool Conflict,
        [property: JsonPropertyName("waiting")] WaitingPeer[] Waiting)
    {
        public string DisplayText()
        {
            var names = Names.Length == 0 ? "名称不明" : string.Join("、", Names);
            var size = Bytes is ulong bytes ? $"{bytes:N0} バイト" : "本体未取得";
            var heading = $"{names} · {size}";
            if (Conflict)
            {
                heading += " · 競合未解決";
            }
            return string.Join("\n", Waiting.Select(peer =>
                $"{(peer.State == "events" ? "変更の受信待ち" : "ピアの確認待ち")}  {peer.Peer[..12]}")
                .Prepend(heading));
        }
    }

    internal sealed record WriterProtectedReport(
        [property: JsonPropertyName("files")] ulong Files,
        [property: JsonPropertyName("bytes")] ulong Bytes,
        [property: JsonPropertyName("missing")] ulong Missing,
        [property: JsonPropertyName("originals")] ProtectedOriginal[] Originals);

    internal sealed record ConflictVersion(
        [property: JsonPropertyName("peer")] string Peer,
        [property: JsonPropertyName("sequence")] ulong Sequence,
        [property: JsonPropertyName("name")] string? Name,
        [property: JsonPropertyName("kind")] string Kind,
        [property: JsonPropertyName("bytes")] ulong? Bytes);

    internal sealed record FileConflict(
        [property: JsonPropertyName("object")] string Object,
        [property: JsonPropertyName("versions")] ConflictVersion[] Versions);

    internal sealed record HistoryContent([property: JsonPropertyName("length")] ulong Length);
    internal sealed record HistoryEntry(
        [property: JsonPropertyName("path")] string[]? Path,
        [property: JsonPropertyName("content")] HistoryContent Content,
        [property: JsonPropertyName("archived_at")] long ArchivedAt);

    internal sealed record WriterHistoryEntry(
        [property: JsonPropertyName("id")] long Id,
        [property: JsonPropertyName("archive")] string Archive,
        [property: JsonPropertyName("replaced_by")] string ReplacedBy,
        [property: JsonPropertyName("current_heads")] string[] CurrentHeads,
        [property: JsonPropertyName("path")] string[]? Path,
        [property: JsonPropertyName("bytes")] ulong Bytes,
        [property: JsonPropertyName("archived_at")] long ArchivedAt)
    {
        public override string ToString() =>
            $"{(Path is null ? "パス不明" : string.Join("/", Path))} · {Bytes:N0} バイト\n" +
            $"{DateTimeOffset.FromUnixTimeSeconds(ArchivedAt).ToLocalTime():g}" +
            (CurrentHeads.Length == 1 ? "" : " · 現在の版が競合中");
    }

    internal sealed record IsolatedEvent(
        [property: JsonPropertyName("peer")] string Peer,
        [property: JsonPropertyName("sequence")] ulong Sequence,
        [property: JsonPropertyName("object")] string Object,
        [property: JsonPropertyName("path_hint")] string? PathHint,
        [property: JsonPropertyName("change")] string Change,
        [property: JsonPropertyName("operation")] string Operation,
        [property: JsonPropertyName("content_sha256")] string? ContentSha256)
    {
        public override string ToString() =>
            $"{PathHint ?? "名前不明"} · {Operation} / {Change}\n{Peer[..Math.Min(Peer.Length, 12)]}:{Sequence}";
    }

    internal sealed record IsolatedArchiveReport(
        [property: JsonPropertyName("share")] string Share,
        [property: JsonPropertyName("previous_generation")] ulong PreviousGeneration,
        [property: JsonPropertyName("next_generation")] ulong NextGeneration,
        [property: JsonPropertyName("events")] IsolatedEvent[] Events,
        [property: JsonPropertyName("copied_blobs")] ulong CopiedBlobs,
        [property: JsonPropertyName("missing_blobs")] string[] MissingBlobs);

    internal sealed record RecoveredSourceArchiveReport(
        [property: JsonPropertyName("files")] JsonElement[] Files,
        [property: JsonPropertyName("missing")] string[][] Missing);

    internal sealed record RecoveredSourceAdoptionPreview(
        [property: JsonPropertyName("files")] AdoptionCandidate[] Files,
        [property: JsonPropertyName("directories")] AdoptionDirectoryCandidate[] Directories,
        [property: JsonPropertyName("missing")] string[][] Missing);

    internal sealed record AdoptionCandidate(
        [property: JsonPropertyName("path")] string[] Path,
        [property: JsonPropertyName("status")] string Status,
        [property: JsonPropertyName("current_versions")] string[] CurrentVersions)
    {
        public override string ToString() =>
            $"{string.Join('/', Path)} · {Status switch {
                "identical" => "現在の版と同一",
                "different" => "現在の版と異なる",
                "deleted_path" => "現在は削除済み",
                "type_conflict" => "現在はフォルダー",
                "ambiguous" => "競合・判定不能",
                _ => "現在の一致先なし（過去の削除は要確認）"
            }}";
    }

    internal sealed record AdoptionDirectoryCandidate(
        [property: JsonPropertyName("path")] string[] Path,
        [property: JsonPropertyName("status")] string Status,
        [property: JsonPropertyName("current_versions")] string[] CurrentVersions)
    {
        public override string ToString() =>
            $"{string.Join('/', Path)} · {Status switch {
                "identical" => "登録済み",
                "type_conflict" => "同名ファイルあり",
                "deleted_path" => "現在は削除済み",
                "ambiguous" => "競合・判定不能",
                _ => "現在の一致先なし（過去の削除は要確認）"
            }}";
    }

    internal sealed record WriterConflictVersion(
        [property: JsonPropertyName("id")] string Id,
        [property: JsonPropertyName("name")] string? Name,
        [property: JsonPropertyName("kind")] string Kind)
    {
        public override string ToString() =>
            $"{Name ?? "削除"} · {Id[..12]} · {(Kind == "deleted" ? "削除" : Kind == "directory" ? "フォルダー" : "ファイル")}";
    }

    internal sealed record WriterConflict(
        [property: JsonPropertyName("versions")] WriterConflictVersion[] Versions)
    {
        public override string ToString() =>
            string.Join(" / ", Versions.Select(version => version.Name ?? "削除")) +
            $" · {Versions.Length} 件の候補";
    }

    internal sealed record TreeSummary(
        [property: JsonPropertyName("files")] ulong Files,
        [property: JsonPropertyName("directories")] ulong Directories,
        [property: JsonPropertyName("skipped")] ulong Skipped);

    internal sealed record MissingSourceFile(
        [property: JsonPropertyName("path")] string[] Path,
        [property: JsonPropertyName("head")] string Head)
    {
        public override string ToString() => string.Join("/", Path);
    }

    private sealed record SyncDetails(
        [property: JsonPropertyName("originals")] ProtectedOriginal[] Originals,
        [property: JsonPropertyName("conflicts")] FileConflict[] Conflicts,
        [property: JsonPropertyName("history")] HistoryEntry[] History,
        [property: JsonPropertyName("history_bytes")] ulong HistoryBytes,
        [property: JsonPropertyName("history_missing")] ulong HistoryMissing);

    internal static (int Status, PullSummary Summary, ProtectedOriginal[] Originals, FileConflict[] Conflicts, HistoryEntry[] History, ulong HistoryBytes, ulong HistoryMissing) Pull(
        string config, string state, string destination, CancellationToken cancellation,
        Action<ulong, ulong>? progress = null)
    {
        byte[] configBytes = Encoding.UTF8.GetBytes(config);
        byte[] stateBytes = Encoding.UTF8.GetBytes(state);
        byte[] destinationBytes = Encoding.UTF8.GetBytes(destination);
        byte[]? json = null;
        int status = PullNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, destinationBytes, (nuint)destinationBytes.Length,
            out PullSummary summary, (_, data, length) =>
            {
                if (length > int.MaxValue)
                {
                    return;
                }
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero, _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0,
            (_, present, total) => progress?.Invoke(present, total));
        if (status != 0)
        {
            return (status, summary, [], [], [], 0, 0);
        }
        var details = json is null ? null : JsonSerializer.Deserialize<SyncDetails>(json);
        return details is null ? (6, summary, [], [], [], 0, 0) :
            (status, summary, details.Originals, details.Conflicts, details.History, details.HistoryBytes, details.HistoryMissing);
    }

    internal static (int Status, WriterHistoryEntry[] Entries) WriterHistory(string config, string state)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        byte[]? json = null;
        var status = WriterHistoryNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, (_, data, length) =>
            {
                if (length > int.MaxValue) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, []) :
            (0, JsonSerializer.Deserialize<WriterHistoryEntry[]>(json) ?? []);
    }

    internal static (int Status, IsolatedArchiveReport? Report) VerifyIsolatedArchive(string config, string archive)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var archiveBytes = Encoding.UTF8.GetBytes(archive);
        byte[]? json = null;
        var status = VerifyIsolatedArchiveNative(configBytes, (nuint)configBytes.Length,
            archiveBytes, (nuint)archiveBytes.Length, (_, data, length) =>
            {
                if (length > int.MaxValue) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<IsolatedArchiveReport>(json));
    }

    internal static (int Status, WriterProtectedReport? Report) WriterProtectedOriginals(string config, string state)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        byte[]? json = null;
        var status = WriterProtectedOriginalsNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, (_, data, length) =>
            {
                if (length > int.MaxValue) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<WriterProtectedReport>(json));
    }

    internal static int RestoreWriterHistory(string config, string state, string archive, string reviewed)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var archiveBytes = Encoding.UTF8.GetBytes(archive);
        var reviewedBytes = Encoding.UTF8.GetBytes(reviewed);
        return WriterRestoreNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, archiveBytes, (nuint)archiveBytes.Length,
            reviewedBytes, (nuint)reviewedBytes.Length);
    }

    internal static int DeleteWriterHistory(string config, string state, WriterHistoryEntry[] entries)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var selected = JsonSerializer.SerializeToUtf8Bytes(entries.Select(entry => new
        {
            id = entry.Id,
            archive = entry.Archive,
            replaced_by = entry.ReplacedBy,
            archived_at = entry.ArchivedAt,
        }).ToArray());
        return WriterDeleteHistoryNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, selected, (nuint)selected.Length);
    }

    internal static (int Status, WriterConflict[] Entries) WriterConflicts(string config, string state)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        byte[]? json = null;
        var status = WriterConflictsNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, (_, data, length) =>
            {
                if (length > int.MaxValue) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, []) :
            (0, JsonSerializer.Deserialize<WriterConflict[]>(json) ?? []);
    }

    internal static int ResolveWriterConflict(string config, string state, string choice, string[] reviewed)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var choiceBytes = Encoding.UTF8.GetBytes(choice);
        var reviewedBytes = JsonSerializer.SerializeToUtf8Bytes(reviewed);
        return WriterResolveNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, choiceBytes, (nuint)choiceBytes.Length,
            reviewedBytes, (nuint)reviewedBytes.Length);
    }

    internal static int ServeWriter(string config, string state, CancellationToken cancellation,
        Action<string> onReady)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        return WriterServeNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, (_, data, length) =>
            {
                if (length > 1024) return;
                var address = new byte[(int)length];
                Marshal.Copy(data, address, 0, address.Length);
                try { onReady(Encoding.UTF8.GetString(address)); }
                catch (InvalidOperationException) { /* Window closed during startup. */ }
            }, _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static int RunRtcBridge(string config, ulong userRelayLimit,
        CancellationToken cancellation, Action<string> onStatus)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        return RtcBridgeNative(configBytes, (nuint)configBytes.Length, userRelayLimit,
            (_, data, length) =>
            {
                if (length > 128) return;
                var bytes = new byte[(int)length];
                Marshal.Copy(data, bytes, 0, bytes.Length);
                onStatus(Encoding.UTF8.GetString(bytes));
            }, _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
    }

    internal static string RtcStatusText(string phase)
    {
        if (phase == "relay-limit") return "TURN中継の使用量上限に達しました。";
        if (phase == "failed") return "WebRTC接続に失敗しました。再接続します…";
        if (phase == "reconnecting") return "WebRTCを再接続しています…";
        if (!phase.StartsWith("route:")) return $"WebRTC {phase}";
        var values = phase.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var route = values[0] == "route:relay" ? "TURN中継" : "直接接続";
        static string Bytes(string value) => ulong.TryParse(value.Split('=')[1], out var bytes)
            ? $"{bytes:N0} バイト" : "不明";
        if (values.Length < 3) return $"WebRTC {route}";
        var cumulative = values.Length >= 4 ? $" / TURN累計 {Bytes(values[3])}" : "";
        return $"WebRTC {route} · 送信 {Bytes(values[1])} / 受信 {Bytes(values[2])}{cumulative}";
    }

    internal static (int Status, string[][] Paths) RecoveredSourceCandidates(string config, string state, string source)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        byte[]? json = null;
        var status = WriterRecoveryCandidatesNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, sourceBytes, (nuint)sourceBytes.Length,
            (_, data, length) =>
            {
                if (length > 8 * 1024 * 1024) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, []) :
            (0, JsonSerializer.Deserialize<string[][]>(json) ?? []);
    }

    internal static int ResumeRecoveredSource(string config, string state, string source)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        return WriterResumeRecoveryNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, sourceBytes, (nuint)sourceBytes.Length);
    }

    internal static (int Status, RecoveredSourceArchiveReport? Report) ArchiveRecoveredSource(
        string config, string state, string source, string output)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        var outputBytes = Encoding.UTF8.GetBytes(output);
        byte[]? json = null;
        var status = WriterArchiveRecoveredSourceNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, sourceBytes, (nuint)sourceBytes.Length,
            outputBytes, (nuint)outputBytes.Length,
            (_, data, length) =>
            {
                if (length > 8 * 1024 * 1024) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<RecoveredSourceArchiveReport>(json));
    }

    internal static (int Status, RecoveredSourceArchiveReport? Report) VerifyRecoveredSourceArchive(string archive)
    {
        var archiveBytes = Encoding.UTF8.GetBytes(archive);
        byte[]? json = null;
        var status = VerifyRecoveredSourceArchiveNative(archiveBytes, (nuint)archiveBytes.Length,
            (_, data, length) =>
            {
                if (length > 8 * 1024 * 1024) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<RecoveredSourceArchiveReport>(json));
    }

    internal static (int Status, RecoveredSourceAdoptionPreview? Preview) PreviewRecoveredSourceArchive(
        string config, string state, string archive)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var archiveBytes = Encoding.UTF8.GetBytes(archive);
        byte[]? json = null;
        var status = WriterPreviewRecoveredSourceArchiveNative(
            configBytes, (nuint)configBytes.Length, stateBytes, (nuint)stateBytes.Length,
            archiveBytes, (nuint)archiveBytes.Length,
            (_, data, length) =>
            {
                if (length > 8 * 1024 * 1024) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, null) :
            (0, JsonSerializer.Deserialize<RecoveredSourceAdoptionPreview>(json));
    }

    internal static int AdoptRecoveredSourceFile(string config, string state,
                                                  string archive, string sharedPath)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var archiveBytes = Encoding.UTF8.GetBytes(archive);
        var pathBytes = Encoding.UTF8.GetBytes(sharedPath);
        return WriterAdoptRecoveredSourceFileNative(
            configBytes, (nuint)configBytes.Length, stateBytes, (nuint)stateBytes.Length,
            archiveBytes, (nuint)archiveBytes.Length, pathBytes, (nuint)pathBytes.Length);
    }

    internal static int AdoptRecoveredSourceDirectory(string config, string state,
                                                       string archive, string sharedPath)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var archiveBytes = Encoding.UTF8.GetBytes(archive);
        var pathBytes = Encoding.UTF8.GetBytes(sharedPath);
        return WriterAdoptRecoveredSourceDirectoryNative(
            configBytes, (nuint)configBytes.Length, stateBytes, (nuint)stateBytes.Length,
            archiveBytes, (nuint)archiveBytes.Length, pathBytes, (nuint)pathBytes.Length);
    }

    internal static (int Status, TreeSummary Summary) RefreshWriterTree(string config, string state, string source)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        byte[]? json = null;
        var status = WriterRefreshTreeNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, sourceBytes, (nuint)sourceBytes.Length,
            (_, data, length) =>
            {
                if (length > 4096) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, new TreeSummary(0, 0, 0)) :
            (0, JsonSerializer.Deserialize<TreeSummary>(json) ?? new TreeSummary(0, 0, 0));
    }

    internal static (int Status, MissingSourceFile[] Files) MissingSourceFiles(string config, string state, string source)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        byte[]? json = null;
        var status = WriterMissingFilesNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, sourceBytes, (nuint)sourceBytes.Length,
            (_, data, length) =>
            {
                if (length > 8 * 1024 * 1024) return;
                json = new byte[(int)length];
                Marshal.Copy(data, json, 0, json.Length);
            }, IntPtr.Zero);
        return status != 0 || json is null ? (status == 0 ? 6 : status, []) :
            (0, JsonSerializer.Deserialize<MissingSourceFile[]>(json) ?? []);
    }

    internal static int DeleteMissingSourceFile(string config, string state, string source, MissingSourceFile file)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        var pathBytes = Encoding.UTF8.GetBytes(string.Join("/", file.Path));
        var headBytes = Encoding.UTF8.GetBytes(file.Head);
        return WriterDeleteMissingFileNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, sourceBytes, (nuint)sourceBytes.Length,
            pathBytes, (nuint)pathBytes.Length, headBytes, (nuint)headBytes.Length);
    }

    internal static int RelocateMissingSourceFile(string config, string state, string source,
        MissingSourceFile file, string destination)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        var pathBytes = Encoding.UTF8.GetBytes(string.Join("/", file.Path));
        var headBytes = Encoding.UTF8.GetBytes(file.Head);
        var destinationBytes = Encoding.UTF8.GetBytes(destination);
        return WriterRelocateMissingFileNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length, sourceBytes, (nuint)sourceBytes.Length,
            pathBytes, (nuint)pathBytes.Length, headBytes, (nuint)headBytes.Length,
            destinationBytes, (nuint)destinationBytes.Length);
    }

    internal static (int Status, ulong EventsAdded) CatchUpWriter(string config, string state,
        string peers, CancellationToken cancellation)
    {
        var configBytes = Encoding.UTF8.GetBytes(config);
        var stateBytes = Encoding.UTF8.GetBytes(state);
        var peerBytes = Encoding.UTF8.GetBytes(peers);
        var status = WriterCatchUpNative(configBytes, (nuint)configBytes.Length,
            stateBytes, (nuint)stateBytes.Length,
            peerBytes, (nuint)peerBytes.Length, out var added,
            _ => cancellation.IsCancellationRequested ? (byte)1 : (byte)0, IntPtr.Zero);
        return (status, added);
    }

    internal static string ErrorMessage(int status) => status switch
    {
        1 or 2 => "接続設定または保存先を確認してください。",
        3 => "ローカルの設定ファイルや保存領域にアクセスできませんでした。",
        4 => "TLS 証明書または秘密鍵を読み込めませんでした。",
        5 => "同期に失敗しました。接続先、証明書、同期先を確認してください。",
        7 => "同期を中断しました。次回は保存済みのデータを再利用します。",
        8 => "古い同期状態が復元された可能性があります。共有元を変更せず、状態の復旧が必要です。",
        9 => "復旧後の共有元に履歴と異なるファイルがあります。自動登録を停止しました。差分を確認してください。",
        10 => "この端末の同期履歴は接続先の保持範囲より古いため、同期を停止しました。再初期同期が必要です。",
        _ => "同期中に内部エラーが発生しました。",
    };

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void OriginalsCallback(IntPtr context, IntPtr data, nuint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate byte CancellationCallback(IntPtr context);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void TransferProgressCallback(IntPtr context, ulong present, ulong total);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_create_share_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int CreateShareNative(byte[] output, nuint outputLength,
        byte[] displayName, nuint displayNameLength, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_issue_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinIssueNative(byte[] config, nuint configLength,
        byte role, ulong ttlSeconds, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_abandon_unprepared_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinAbandonUnpreparedNative(byte[] config, nuint configLength,
        byte[] room, nuint roomLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_begin_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinBeginNative(byte[] key, nuint keyLength,
        byte[] name, nuint nameLength, byte[] output, nuint outputLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_fetch_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinFetchNative(byte[] draft, nuint draftLength,
        byte[] output, nuint outputLength, OriginalsCallback status,
        CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_accept_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinAcceptNative(byte[] draft, nuint draftLength,
        byte[] package, nuint packageLength, byte[] output, nuint outputLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_peers_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinPeersNative(byte[] config, nuint configLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_set_local_name_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinSetLocalNameNative(byte[] config, nuint configLength,
        byte[] peer, nuint peerLength, byte[] name, nuint nameLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_serve_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinServeNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] room, nuint roomLength,
        OriginalsCallback status, CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_readiness_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinReadinessNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] room, nuint roomLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_activate_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinActivateNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] room, nuint roomLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_serve_existing_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinServeExistingNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] room, nuint roomLength,
        byte[] peer, nuint peerLength, OriginalsCallback status,
        CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_revoke_readiness_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int RevokeReadinessNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] removed, nuint removedLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_revoke_serve_existing_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int RevokeServeExistingNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] removed, nuint removedLength,
        byte[] peer, nuint peerLength, OriginalsCallback status,
        CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_revoke_activate_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int RevokeActivateNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] removed, nuint removedLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_fetch_existing_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinFetchExistingNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] output, nuint outputLength,
        OriginalsCallback status, CancellationCallback cancellation,
        OriginalsCallback result, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_apply_existing_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinApplyExistingNative(byte[] previous, nuint previousLength,
        byte[] staged, nuint stagedLength, byte[] state, nuint stateLength,
        OriginalsCallback status, CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_notify_existing_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinNotifyExistingNative(byte[] config, nuint configLength,
        byte[] state, nuint stateLength, byte[] peer, nuint peerLength,
        OriginalsCallback status, CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_serve_activation_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinServeActivationNative(byte[] previous, nuint previousLength,
        byte[] current, nuint currentLength, byte[] state, nuint stateLength,
        byte[] room, nuint roomLength, OriginalsCallback status,
        CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_join_confirm_activation_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int JoinConfirmActivationNative(byte[] draft, nuint draftLength,
        byte[] joined, nuint joinedLength, byte[] state, nuint stateLength,
        OriginalsCallback status, CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_rtc_bridge_run_v2", CallingConvention = CallingConvention.Cdecl)]
    private static extern int RtcBridgeNative(byte[] config, nuint configLength, ulong userRelayLimit,
        OriginalsCallback status, CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_pull_v7", CallingConvention = CallingConvention.Cdecl)]
    private static extern int PullNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] destination, nuint destinationLength, out PullSummary summary,
        OriginalsCallback originals, IntPtr context, CancellationCallback cancellation,
        TransferProgressCallback progress);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_recover_receiver_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int RecoverReceiverNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] destination, nuint destinationLength, out ulong eventsAdded,
        CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_preview_receiver_rejoin_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int PreviewReceiverRejoinNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] destination, nuint destinationLength, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_archive_receiver_rejoin_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ArchiveReceiverRejoinNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] destination, nuint destinationLength, byte[] output, nuint outputLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_stage_receiver_rejoin_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int StageReceiverRejoinNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] destination, nuint destinationLength, byte[] archive, nuint archiveLength,
        byte[] stagedDb, nuint stagedDbLength, byte[] stagedFiles, nuint stagedFilesLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_prepare_receiver_rejoin_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int PrepareReceiverRejoinNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] destination, nuint destinationLength, byte[] archive, nuint archiveLength,
        byte[] stagedDb, nuint stagedDbLength, byte[] stagedFiles, nuint stagedFilesLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_activate_receiver_rejoin_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ActivateReceiverRejoinNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] destination, nuint destinationLength, byte[] archive, nuint archiveLength,
        byte[] stagedDb, nuint stagedDbLength, byte[] stagedFiles, nuint stagedFilesLength,
        byte[] preparedDestination, nuint preparedDestinationLength,
        byte[] preparedState, nuint preparedStateLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_resume_receiver_rejoin_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ResumeReceiverRejoinNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_history", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterHistoryNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_verify_isolated_archive_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int VerifyIsolatedArchiveNative(
        byte[] config, nuint configLength, byte[] archive, nuint archiveLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_protected_originals", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterProtectedOriginalsNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_restore", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterRestoreNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] archive, nuint archiveLength, byte[] reviewed, nuint reviewedLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_delete_history", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterDeleteHistoryNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] selection, nuint selectionLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_conflicts", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterConflictsNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_resolve", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterResolveNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] choice, nuint choiceLength, byte[] reviewed, nuint reviewedLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_serve", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterServeNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        OriginalsCallback ready, CancellationCallback cancellation, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_refresh_tree", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterRefreshTreeNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] source, nuint sourceLength, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_recovery_candidates_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterRecoveryCandidatesNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] source, nuint sourceLength, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_archive_recovered_source_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterArchiveRecoveredSourceNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] source, nuint sourceLength, byte[] output, nuint outputLength,
        OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_verify_recovered_source_archive_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int VerifyRecoveredSourceArchiveNative(
        byte[] archive, nuint archiveLength, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_preview_recovered_source_archive_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterPreviewRecoveredSourceArchiveNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] archive, nuint archiveLength, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_adopt_recovered_source_file_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterAdoptRecoveredSourceFileNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] archive, nuint archiveLength, byte[] sharedPath, nuint sharedPathLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_adopt_recovered_source_directory_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterAdoptRecoveredSourceDirectoryNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] archive, nuint archiveLength, byte[] sharedPath, nuint sharedPathLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_resume_after_recovery_v1", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterResumeRecoveryNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] source, nuint sourceLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_missing_files", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterMissingFilesNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] source, nuint sourceLength, OriginalsCallback callback, IntPtr context);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_delete_missing_file", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterDeleteMissingFileNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] source, nuint sourceLength, byte[] sharedPath, nuint sharedPathLength,
        byte[] reviewed, nuint reviewedLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_relocate_missing_file", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterRelocateMissingFileNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] source, nuint sourceLength, byte[] sharedPath, nuint sharedPathLength,
        byte[] reviewed, nuint reviewedLength, byte[] destination, nuint destinationLength);

    [DllImport("p2p_sync_core", EntryPoint = "p2p_sync_writer_catch_up_v2", CallingConvention = CallingConvention.Cdecl)]
    private static extern int WriterCatchUpNative(
        byte[] config, nuint configLength, byte[] state, nuint stateLength,
        byte[] peers, nuint peersLength, out ulong eventsAdded,
        CancellationCallback cancellation, IntPtr context);
}
