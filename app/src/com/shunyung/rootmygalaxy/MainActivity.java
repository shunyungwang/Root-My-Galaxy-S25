/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Based on the CVE-2026-98260 app by woshigenm <woshigenm@gmail.com>.
 * Redesigned UI, bilingual UI, one-tap flow and multi-SU-manager support by
 * Shunyung Wang, 2026.
 */

package com.shunyung.rootmygalaxy;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import com.shunyung.rootmygalaxy.s25.R;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

public class MainActivity extends Activity {
    private static final String AUTHOR = "Shunyung Wang";
    private static final String REPO = "Root-My-Galaxy-S25";
    private static final String PREFS = Strings.PREFS;
    private static final String PREF_EXPLOIT = "exploit";
    private static final String PREF_MANAGER_98260 = "manager_98260";
    private static final String PREF_MANAGER_99491 = "manager_99491";
    private static final String PREF_MANAGER_98260_ORDER = "manager_98260_order";
    private static final String RUN_RESULT = "result.env";
    private static final String[] EXPLOIT_MODES = {"98260", "99491"};
    // The SU manager catalog (flavors, packages, version rules) is generated
    // into Managers.java from app/assets/profiles/managers.json.
    private static final int REQ_SHIZUKU = 1001;
    // KernelSU Next late-load runs its module stages with a 35s boot
    // deadline; keep the receipt window past that so a slow late-load is not
    // reported as an error when Shizuku stops.
    private static final long MODULE_RECOVERY_TIMEOUT_MS = 90_000L;
    private static final long MODULE_RECOVERY_TIMEOUT_99491_MS = 90_000L;
    private static final long MODULE_RECOVERY_TIMEOUT_ONSU_MS = 75_000L;
    private static final long MODULE_RECOVERY_POLL_MS = 250L;
    private static final String SU_ID_PROBE_CMD =
            "if command -v su >/dev/null 2>&1; then "
                    + "if command -v timeout >/dev/null 2>&1; then "
                    + "timeout 3 su -c id </dev/null 2>&1; "
                    + "else su -c id </dev/null 2>&1; fi; fi";
    private static final String ENDGAME_LOG_NAME = "root.endgame.log";

    // Palette — dark neutral.
    private static final int BG = 0xFF0D1014;
    private static final int SURFACE = 0xFF161A21;
    private static final int SURFACE_ALT = 0xFF1D232C;
    private static final int INK = 0xFFECEFF4;
    private static final int MUTED = 0xFF8B95A3;
    private static final int HAIRLINE = 0xFF2A313C;
    private static final int SUCCESS = 0xFF4CC38A;
    private static final int WARN = 0xFFE5B567;
    private static final int ERROR = 0xFFF07167;
    private static final int ACCENT = 0xFF8BB8F8;
    private static final int BTN_TEXT = 0xFF0D1014;
    private static final int LOG_BG = 0xFF090B0F;
    private static final int LOG_TEXT = 0xFFD8DEE7;
    private static final int LOG_HIGHLIGHT = 0xFF9CC3FF;
    private static final int LOG_SUCCESS = 0xFF6FD3A0;
    private static final int LOG_ERROR = 0xFFFF8B80;

    private String lang = "zh";
    private String runningKernel = "?";
    private volatile KernelProfiles profiles;
    private volatile String profilesError;
    private volatile KernelProfiles.Profile activeProfile;
    private boolean profileLoadDone;
    private ListView logList;
    private LogAdapter logAdapter;
    private final ArrayList<String> logLines = new ArrayList<>();
    private Button runButton;
    private Button cleanButton;
    private Button exportButton;
    private TextView langButton;
    private TextView subtitleView;
    private TextView bylineView;
    private TextView statusTitleView;
    private View statusDot;
    private TextView kernelView;
    private TextView rootLabelView;
    private TextView rootStatusView;
    private TextView shizukuStatusView;
    private final AtomicBoolean rootCheckInFlight = new AtomicBoolean();
    private final AtomicBoolean diagnosticsInFlight = new AtomicBoolean();
    private TextView exploitLabelView;
    private Spinner exploitSpinner;
    private ExploitAdapter exploitAdapter;
    private TextView managerLabelView;
    private TextView logTitleView;
    private TextView diagView;
    private TextView copyView;
    private Spinner managerSpinner;
    private ManagerAdapter managerAdapter;
    private int manager98260Pos;
    private int manager99491Pos;
    private boolean pendingOneClick;
    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (request, result) -> {
                log(s(R.string.shizuku_permission_result_prefix) + result);
                if (result == PackageManager.PERMISSION_GRANTED) {
                    if (pendingOneClick) {
                        pendingOneClick = false;
                        startOneClickThread();
                    }
                    refreshShizukuStatus();
                    checkRootStatus();
                } else {
                    refreshShizukuStatus();
                }
            };
    private final JobController.Listener jobListener = new JobController.Listener() {
        @Override
        public void onLogsChanged() {
            syncLogsFromController();
        }

        @Override
        public void onJobChanged() {
            applyJobState();
        }
    };

    private boolean zh() {
        return !"en".equals(lang);
    }

    private String s(int resId, Object... args) {
        return Strings.get(this, resId, args);
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        lang = Strings.lang(this);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
            v.setPadding(bars.left + dp(18), bars.top + dp(16),
                    bars.right + dp(18), bars.bottom + dp(12));
            return insets;
        });

        // ---------- Header ----------
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setOnClickListener(v -> showAbout());

        ImageView icon = new ImageView(this);
        icon.setImageDrawable(getApplicationInfo().loadIcon(getPackageManager()));
        int iconSize = dp(42);
        header.addView(icon, new LinearLayout.LayoutParams(iconSize, iconSize));

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(dp(12), 0, dp(8), 0);
        TextView title = new TextView(this);
        title.setText(s(R.string.app_name));
        title.setTextColor(INK);
        title.setTextSize(22f);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        title.setIncludeFontPadding(false);
        titles.addView(title);

        subtitleView = new TextView(this);
        subtitleView.setTextColor(MUTED);
        subtitleView.setTextSize(11.5f);
        subtitleView.setPadding(0, dp(4), 0, 0);
        titles.addView(subtitleView);

        bylineView = new TextView(this);
        bylineView.setTextColor(MUTED);
        bylineView.setTextSize(11.5f);
        bylineView.setPadding(0, dp(2), 0, 0);
        titles.addView(bylineView);
        header.addView(titles, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        langButton = new TextView(this);
        langButton.setTextSize(12f);
        langButton.setTextColor(INK);
        langButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        langButton.setGravity(Gravity.CENTER);
        langButton.setPadding(dp(12), dp(8), dp(12), dp(8));
        langButton.setBackground(rounded(SURFACE, 8, HAIRLINE, 1));
        langButton.setOnClickListener(v -> toggleLanguage());
        header.addView(langButton);
        root.addView(header);

        // ---------- Status ----------
        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackground(rounded(SURFACE, 12, HAIRLINE, 1));
        statusCard.setPadding(dp(14), dp(14), dp(14), dp(14));
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = dp(16);
        root.addView(statusCard, cardLp);

        runningKernel = System.getProperty("os.version", "?");

        LinearLayout statusRow = new LinearLayout(this);
        statusRow.setOrientation(LinearLayout.HORIZONTAL);
        statusRow.setGravity(Gravity.CENTER_VERTICAL);
        statusDot = new View(this);
        statusDot.setBackground(circle(MUTED));
        statusRow.addView(statusDot, new LinearLayout.LayoutParams(dp(8), dp(8)));

        statusTitleView = new TextView(this);
        statusTitleView.setTextSize(14f);
        statusTitleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        statusTitleView.setPadding(dp(10), 0, 0, 0);
        statusRow.addView(statusTitleView);
        statusCard.addView(statusRow);

        kernelView = new TextView(this);
        kernelView.setTextColor(MUTED);
        kernelView.setTextSize(11.5f);
        kernelView.setTypeface(Typeface.MONOSPACE);
        kernelView.setPadding(0, dp(8), 0, 0);
        kernelView.setLineSpacing(dp(3), 1f);
        statusCard.addView(kernelView);

        View statusRule = new View(this);
        statusRule.setBackgroundColor(HAIRLINE);
        LinearLayout.LayoutParams statusRuleLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        statusRuleLp.topMargin = dp(11);
        statusRuleLp.bottomMargin = dp(10);
        statusCard.addView(statusRule, statusRuleLp);

        LinearLayout rootRow = new LinearLayout(this);
        rootRow.setOrientation(LinearLayout.HORIZONTAL);
        rootRow.setGravity(Gravity.CENTER_VERTICAL);
        rootLabelView = new TextView(this);
        rootLabelView.setTextSize(12f);
        rootLabelView.setTextColor(MUTED);
        rootLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        rootRow.addView(rootLabelView, new LinearLayout.LayoutParams(
                dp(82), ViewGroup.LayoutParams.WRAP_CONTENT));
        rootStatusView = new TextView(this);
        rootStatusView.setTextSize(13f);
        rootStatusView.setTextColor(MUTED);
        rootStatusView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        rootStatusView.setPadding(dp(10), 0, 0, 0);
        rootRow.addView(rootStatusView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusCard.addView(rootRow);

        LinearLayout shizukuRow = new LinearLayout(this);
        shizukuRow.setOrientation(LinearLayout.HORIZONTAL);
        shizukuRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams shizukuRowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        shizukuRowLp.topMargin = dp(6);
        TextView shizukuLabelView = new TextView(this);
        shizukuLabelView.setText("Shizuku");
        shizukuLabelView.setTextSize(12f);
        shizukuLabelView.setTextColor(MUTED);
        shizukuLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        shizukuRow.addView(shizukuLabelView, new LinearLayout.LayoutParams(
                dp(82), ViewGroup.LayoutParams.WRAP_CONTENT));
        shizukuStatusView = new TextView(this);
        shizukuStatusView.setTextSize(13f);
        shizukuStatusView.setTextColor(MUTED);
        shizukuStatusView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        shizukuStatusView.setPadding(dp(10), 0, 0, 0);
        shizukuRow.addView(shizukuStatusView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusCard.addView(shizukuRow, shizukuRowLp);

        // ---------- Exploit selector ----------
        exploitLabelView = new TextView(this);
        exploitLabelView.setTextSize(12.5f);
        exploitLabelView.setTextColor(MUTED);
        exploitLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams exploitLabelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        exploitLabelLp.topMargin = dp(14);
        exploitLabelLp.bottomMargin = dp(6);
        root.addView(exploitLabelView, exploitLabelLp);

        exploitSpinner = new Spinner(this);
        exploitSpinner.setBackground(rounded(SURFACE, 10, HAIRLINE, 1));
        exploitSpinner.setPadding(dp(8), 0, dp(8), 0);
        exploitSpinner.setPopupBackgroundDrawable(rounded(SURFACE_ALT, 10, HAIRLINE, 1));
        exploitAdapter = new ExploitAdapter();
        exploitSpinner.setAdapter(exploitAdapter);
        root.addView(exploitSpinner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));

        // ---------- Manager selector ----------
        managerLabelView = new TextView(this);
        managerLabelView.setTextSize(12.5f);
        managerLabelView.setTextColor(MUTED);
        managerLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        labelLp.topMargin = dp(14);
        labelLp.bottomMargin = dp(6);
        root.addView(managerLabelView, labelLp);

        managerSpinner = new Spinner(this);
        managerSpinner.setBackground(rounded(SURFACE, 10, HAIRLINE, 1));
        managerSpinner.setPadding(dp(8), 0, dp(8), 0);
        managerSpinner.setPopupBackgroundDrawable(rounded(SURFACE_ALT, 10, HAIRLINE, 1));
        managerAdapter = new ManagerAdapter();
        managerSpinner.setAdapter(managerAdapter);
        root.addView(managerSpinner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));

        // ---------- Primary action ----------
        runButton = new Button(this);
        runButton.setTextColor(BTN_TEXT);
        runButton.setTextSize(15.5f);
        runButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        runButton.setAllCaps(false);
        runButton.setStateListAnimator(null);
        runButton.setBackground(primaryButtonBg());
        LinearLayout.LayoutParams runLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(50));
        runLp.topMargin = dp(14);
        root.addView(runButton, runLp);

        // ---------- Secondary actions ----------
        LinearLayout secondary = new LinearLayout(this);
        secondary.setOrientation(LinearLayout.HORIZONTAL);
        cleanButton = ghostButton("");
        exportButton = ghostButton("");
        LinearLayout.LayoutParams ghostLp1 = new LinearLayout.LayoutParams(
                0, dp(42), 1f);
        ghostLp1.topMargin = dp(8);
        ghostLp1.rightMargin = dp(4);
        LinearLayout.LayoutParams ghostLp2 = new LinearLayout.LayoutParams(
                0, dp(42), 1f);
        ghostLp2.topMargin = dp(8);
        ghostLp2.leftMargin = dp(4);
        secondary.addView(cleanButton, ghostLp1);
        secondary.addView(exportButton, ghostLp2);
        root.addView(secondary);

        // ---------- Log panel ----------
        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        logCard.setBackground(rounded(LOG_BG, 12, HAIRLINE, 1));
        LinearLayout.LayoutParams logCardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        logCardLp.topMargin = dp(14);
        root.addView(logCard, logCardLp);

        LinearLayout logHeader = new LinearLayout(this);
        logHeader.setOrientation(LinearLayout.HORIZONTAL);
        logHeader.setGravity(Gravity.CENTER_VERTICAL);
        logHeader.setPadding(dp(14), dp(10), dp(10), dp(8));
        logTitleView = new TextView(this);
        logTitleView.setTextSize(12.5f);
        logTitleView.setTextColor(MUTED);
        logTitleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        logHeader.addView(logTitleView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        diagView = new TextView(this);
        diagView.setTextColor(ACCENT);
        diagView.setTextSize(12.5f);
        diagView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        diagView.setPadding(dp(10), dp(4), dp(6), dp(4));
        diagView.setOnClickListener(v -> showDiagnosticsDialog());
        logHeader.addView(diagView);
        copyView = new TextView(this);
        copyView.setTextColor(ACCENT);
        copyView.setTextSize(12.5f);
        copyView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        copyView.setPadding(dp(6), dp(4), dp(6), dp(4));
        copyView.setOnClickListener(v -> copyUiLog());
        logHeader.addView(copyView);
        logCard.addView(logHeader);

        View logRule = new View(this);
        logRule.setBackgroundColor(HAIRLINE);
        logCard.addView(logRule, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        logList = new ListView(this);
        logList.setBackgroundColor(Color.TRANSPARENT);
        logList.setCacheColorHint(Color.TRANSPARENT);
        logList.setDivider(null);
        logList.setDividerHeight(0);
        logList.setSelector(new ColorDrawable(Color.TRANSPARENT));
        logList.setOverScrollMode(View.OVER_SCROLL_NEVER);
        logList.setSmoothScrollbarEnabled(false);
        logList.setTranscriptMode(ListView.TRANSCRIPT_MODE_NORMAL);
        logList.setPadding(dp(8), dp(6), dp(8), dp(10));
        logList.setClipToPadding(false);
        logAdapter = new LogAdapter();
        logList.setAdapter(logAdapter);
        logCard.addView(logList, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        WindowInsetsController controller = getWindow().getDecorView().getWindowInsetsController();
        if (controller != null) {
            controller.setSystemBarsAppearance(0,
                    WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                            | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
        }

        Shizuku.addRequestPermissionResultListener(permissionListener);

        runButton.setOnClickListener(v -> requestOneClick());
        cleanButton.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(s(R.string.action_clean))
                .setMessage(s(R.string.clean_confirm_message, AssetDeployer.WORK))
                .setPositiveButton(s(R.string.clean_confirm_button), (d, w) -> startClean())
                .setNegativeButton(s(R.string.action_cancel), null)
                .show());
        exportButton.setOnClickListener(v -> exportLogToSdcard());

        SharedPreferences bootPrefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String savedExploit = bootPrefs.getString(PREF_EXPLOIT, "98260");
        int startExploit = "99491".equals(savedExploit) ? 1 : 0;
        manager98260Pos = bootPrefs.getInt(PREF_MANAGER_98260, 0);
        if (bootPrefs.getInt(PREF_MANAGER_98260_ORDER, 0) < 2) {
            // Older 98260 menu order (OneSU was row 3, not row 1).
            if (manager98260Pos == 1) manager98260Pos = 2;
            else if (manager98260Pos == 2) manager98260Pos = 3;
            else if (manager98260Pos == 3) manager98260Pos = 1;
            bootPrefs.edit()
                    .putInt(PREF_MANAGER_98260, manager98260Pos)
                    .putInt(PREF_MANAGER_98260_ORDER, 2)
                    .apply();
        }
        if (manager98260Pos < 0 || manager98260Pos >= Managers.UI_PKGS.length)
            manager98260Pos = 0;
        manager99491Pos = bootPrefs.getInt(PREF_MANAGER_99491, 0);
        if (manager99491Pos < 0 || manager99491Pos >= Managers.UI_PKGS.length)
            manager99491Pos = 0;
        exploitSpinner.setSelection(startExploit, false);
        managerSpinner.setSelection(startExploit == 1 ? manager99491Pos : manager98260Pos, false);
        managerSpinner.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(android.widget.AdapterView<?> parent, View view, int position, long id) {
                if (is99491()) {
                    manager99491Pos = position;
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                            .putInt(PREF_MANAGER_99491, position).apply();
                } else {
                    manager98260Pos = position;
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                            .putInt(PREF_MANAGER_98260, position).apply();
                }
            }

            @Override
            public void onNothingSelected(android.widget.AdapterView<?> parent) {
            }
        });
        exploitSpinner.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(android.widget.AdapterView<?> parent, View view, int position, long id) {
                int p = Math.max(0, Math.min(position, EXPLOIT_MODES.length - 1));
                String mode = EXPLOIT_MODES[p];
                SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
                String prev = prefs.getString(PREF_EXPLOIT, "98260");
                if (mode.equals(prev))
                    return;
                prefs.edit().putString(PREF_EXPLOIT, mode).apply();
                if (managerAdapter != null)
                    managerAdapter.notifyDataSetChanged();
                if (managerSpinner != null)
                    managerSpinner.setSelection("99491".equals(mode) ? manager99491Pos : manager98260Pos, false);
                if ("99491".equals(mode))
                    log(s(R.string.switched_99491,
                            zh() ? Managers.NAMES_ZH : Managers.NAMES_EN));
                else
                    log(s(R.string.switched_98260));
                applyLanguage();
            }

            @Override
            public void onNothingSelected(android.widget.AdapterView<?> parent) {
            }
        });

        JobController.restoreLog(this);
        JobController.setListener(jobListener);
        syncLogsFromController();
        applyLanguage();
        applyJobState();
        log(s(R.string.log_welcome, AppVersion.NAME, AUTHOR));
        if (!JobController.isActive())
            logLastResult();
        loadProfilesAsync();
    }

    /** Loads profiles off the UI thread, then fills in the status and log. */
    private void loadProfilesAsync() {
        new Thread(() -> {
            KernelProfiles loaded = null;
            String err = null;
            KernelProfiles.Profile selected = null;
            try {
                loaded = KernelProfiles.load(getAssets());
                selected = loaded.selectByRelease(runningKernel);
            } catch (KernelProfiles.ProfileException e) {
                err = e.getMessage();
            } catch (Throwable e) {
                err = String.valueOf(e);
            }
            final KernelProfiles loadedProfiles = loaded;
            final String loadError = err;
            final KernelProfiles.Profile selectedProfile = selected;
            runOnUiThread(() -> {
                if (isDestroyed())
                    return;
                profiles = loadedProfiles;
                profilesError = loadError;
                activeProfile = selectedProfile;
                profileLoadDone = true;
                if (profilesError != null)
                    log(s(R.string.profile_error_prefix) + profilesError);
                log(s(R.string.kernel_profile_prefix)
                        + (activeProfile != null
                        ? activeProfile.core.release + " (" + activeProfile.core.displayName + ")"
                        : s(R.string.kernel_not_supported_inline)));
                log(s(R.string.exploits_supported,
                        zh() ? Managers.NAMES_ZH : Managers.NAMES_EN));
                log(s(R.string.start_shizuku_hint));
                JobController.Kind kind = JobController.currentKind();
                if (kind != null)
                    log(s(R.string.bg_job_running, s(kind == JobController.Kind.RUN
                            ? R.string.job_kind_run : R.string.job_kind_clean)));
                applyLanguage();
                applyJobState();
                autoRequestShizuku();
            });
        }, "rootmygalaxy-profile-load").start();
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        JobController.clearListener(jobListener);
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshShizukuStatus();
        checkRootStatus();
    }

    private void toggleLanguage() {
        lang = zh() ? "en" : "zh";
        Strings.saveLang(this, lang);
        applyLanguage();
        refreshShizukuStatus();
        checkRootStatus();
    }

    private void applyLanguage() {
        if (subtitleView != null)
            subtitleView.setText("CVE-2026-98260 · CVE-2026-99491  /  v" + AppVersion.NAME);
        if (bylineView != null)
            bylineView.setText(s(R.string.byline_prefix) + AUTHOR);
        if (langButton != null)
            langButton.setText(zh() ? "EN" : "繁中");
        if (statusTitleView != null) {
            if (!profileLoadDone) {
                statusTitleView.setText(s(R.string.status_loading_profiles));
                statusTitleView.setTextColor(MUTED);
            } else if (profilesError != null) {
                statusTitleView.setText(s(R.string.status_kernel_profile_error));
                statusTitleView.setTextColor(ERROR);
            } else if (activeProfile != null) {
                statusTitleView.setText(s(R.string.status_kernel_profile_matched));
                statusTitleView.setTextColor(SUCCESS);
            } else {
                statusTitleView.setText(s(R.string.status_kernel_not_supported));
                statusTitleView.setTextColor(ERROR);
            }
        }
        if (statusDot != null) {
            int dotColor = !profileLoadDone ? MUTED
                    : (profilesError == null && activeProfile != null) ? SUCCESS : ERROR;
            statusDot.setBackground(circle(dotColor));
        }
        if (kernelView != null) {
            String detail;
            if (!profileLoadDone)
                detail = s(R.string.status_loading_profiles);
            else if (profilesError != null)
                detail = s(R.string.profile_error_prefix) + profilesError;
            else if (activeProfile != null)
                detail = activeProfile.core.displayName + "\n" + verifiedSummary();
            else
                detail = s(R.string.unsupported_kernel_supported)
                        + (profiles != null ? profiles.supportedReleasesText() : "?");
            kernelView.setText(runningKernel + "\n" + detail);
        }
        if (rootLabelView != null)
            rootLabelView.setText(s(R.string.label_root_status));
        if (exploitLabelView != null)
            exploitLabelView.setText(s(R.string.label_exploit));
        if (managerLabelView != null)
            managerLabelView.setText(s(R.string.label_su_manager));
        if (exploitAdapter != null)
            exploitAdapter.notifyDataSetChanged();
        if (managerAdapter != null)
            managerAdapter.notifyDataSetChanged();
        if (runButton != null)
            runButton.setText(s(R.string.action_root));
        if (cleanButton != null)
            cleanButton.setText(s(R.string.action_clean));
        if (exportButton != null)
            exportButton.setText(s(R.string.action_export_log));
        if (logTitleView != null)
            logTitleView.setText(s(R.string.label_log));
        if (diagView != null)
            diagView.setText(s(R.string.action_diagnostics));
        if (copyView != null)
            copyView.setText(s(R.string.action_copy));
    }

    private boolean is99491() {
        return "99491".equals(selectedExploit());
    }

    private String selectedExploit() {
        int pos = exploitSpinner != null ? exploitSpinner.getSelectedItemPosition() : 0;
        if (pos < 0 || pos >= EXPLOIT_MODES.length)
            pos = 0;
        return EXPLOIT_MODES[pos];
    }

    private int managerCount() {
        return Managers.UI_PKGS.length;
    }

    private String managerLabel(int position) {
        if (position <= 0 || position >= Managers.UI_PKGS.length)
            return s(R.string.auto_manager);
        String note = zh() ? Managers.UI_NOTE_ZH[position] : Managers.UI_NOTE_EN[position];
        String extra = "";
        if (!note.isEmpty())
            extra = zh() ? "（" + note + "）" : " (" + note + ")";
        return Managers.UI_NAMES[position] + "  ·  " + Managers.UI_PKGS[position] + extra;
    }

    private String exploitLabel(int position) {
        String base = position == 1
                ? "CVE-2026-99491 · Wacom HID UAF"
                : "CVE-2026-98260 · POSIX CPU timer UAF";
        if (activeProfile != null)
            base += "  ·  " + exploitStatusText(position == 1 ? "99491" : "98260");
        return base;
    }

    private String exploitStatusText(String exploit) {
        KernelProfiles.ExploitProfile ep = activeProfile.exploit(exploit);
        if (ep == null)
            return s(R.string.exploit_not_available);
        return ep.verified ? s(R.string.verified) : s(R.string.unverified);
    }

    private String verifiedSummary() {
        return "CVE-2026-98260: " + exploitStatusText("98260")
                + " · CVE-2026-99491: " + exploitStatusText("99491");
    }

    private String profileInfoText() {
        if (profilesError != null)
            return s(R.string.profile_error_prefix) + profilesError;
        if (activeProfile != null)
            return activeProfile.core.release + "\n"
                    + activeProfile.core.displayName + "\n" + verifiedSummary();
        if (profiles != null)
            return s(R.string.unsupported_kernel_supported)
                    + profiles.supportedReleasesText();
        return "?";
    }

    private void showAbout() {
        String appName = s(R.string.app_name);
        new AlertDialog.Builder(this)
                .setTitle(s(R.string.about_title, appName))
                .setMessage(appName + " v" + AppVersion.NAME + "\n"
                        + s(R.string.about_author, AUTHOR) + "\n"
                        + s(R.string.about_repo, REPO) + "\n\n"
                        + s(R.string.about_profile_heading)
                        + profileInfoText() + "\n\n"
                        + "CVE-2026-98260 — Linux kernel POSIX CPU timer use-after-free.\n"
                        + "CVE-2026-99491 — Wacom HID use-after-free.\n\n"
                        + s(R.string.about_managers,
                                zh() ? Managers.NAMES_ZH : Managers.NAMES_EN))
                .setPositiveButton(s(R.string.action_close), null)
                .show();
    }

    // ---------- Style helpers ----------

    private GradientDrawable rounded(int fill, float radiusDp, int strokeColor, float strokeDp) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.RECTANGLE);
        g.setColor(fill);
        g.setCornerRadius(dp((int) radiusDp));
        if (strokeDp > 0)
            g.setStroke(dp((int) strokeDp), strokeColor);
        return g;
    }

    private GradientDrawable circle(int fill) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.OVAL);
        g.setColor(fill);
        return g;
    }

    private StateListDrawable primaryButtonBg() {
        StateListDrawable sl = new StateListDrawable();
        GradientDrawable disabled = rounded(SURFACE_ALT, 10, HAIRLINE, 1);
        GradientDrawable pressed = rounded(0xFFC5D0DE, 10, 0, 0);
        GradientDrawable normal = rounded(0xFFE8EDF3, 10, 0, 0);
        sl.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        sl.addState(new int[]{android.R.attr.state_pressed}, pressed);
        sl.addState(new int[]{}, normal);
        return sl;
    }

    private StateListDrawable ghostButtonBg() {
        StateListDrawable sl = new StateListDrawable();
        GradientDrawable disabled = rounded(SURFACE, 10, HAIRLINE, 1);
        GradientDrawable pressed = rounded(SURFACE_ALT, 10, HAIRLINE, 1);
        GradientDrawable normal = rounded(SURFACE, 10, HAIRLINE, 1);
        sl.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        sl.addState(new int[]{android.R.attr.state_pressed}, pressed);
        sl.addState(new int[]{}, normal);
        return sl;
    }

    private Button ghostButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(INK);
        b.setTextSize(13f);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setAllCaps(false);
        b.setStateListAnimator(null);
        b.setBackground(ghostButtonBg());
        return b;
    }

    private final class ManagerAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return managerCount();
        }

        @Override
        public Object getItem(int position) {
            return managerLabel(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        private TextView makeView(int position, boolean dropdown) {
            TextView tv = new TextView(MainActivity.this);
            tv.setText(managerLabel(position));
            tv.setTextColor(INK);
            tv.setTextSize(13.5f);
            tv.setSingleLine(true);
            tv.setGravity(Gravity.CENTER_VERTICAL);
            tv.setPadding(dp(12), dp(12), dp(12), dp(12));
            if (dropdown)
                tv.setBackgroundColor(SURFACE_ALT);
            return tv;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            return makeView(position, false);
        }

        @Override
        public View getDropDownView(int position, View convertView, ViewGroup parent) {
            return makeView(position, true);
        }
    }

    private final class ExploitAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return EXPLOIT_MODES.length;
        }

        @Override
        public Object getItem(int position) {
            return exploitLabel(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        private TextView makeView(int position, boolean dropdown) {
            TextView tv = new TextView(MainActivity.this);
            tv.setText(exploitLabel(position));
            tv.setTextColor(INK);
            tv.setTextSize(13.5f);
            tv.setSingleLine(true);
            tv.setGravity(Gravity.CENTER_VERTICAL);
            tv.setPadding(dp(12), dp(12), dp(12), dp(12));
            if (dropdown)
                tv.setBackgroundColor(SURFACE_ALT);
            return tv;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            return makeView(position, false);
        }

        @Override
        public View getDropDownView(int position, View convertView, ViewGroup parent) {
            return makeView(position, true);
        }
    }

    // ---------- State / workflow ----------

    private void applyJobState() {
        setControlsEnabled(!JobController.isActive());
    }

    private void setControlsEnabled(boolean enabled) {
        boolean on = enabled && profileLoadDone;
        if (runButton != null) {
            runButton.setEnabled(on);
            runButton.setAlpha(on ? 1f : 0.55f);
        }
        if (cleanButton != null) {
            cleanButton.setEnabled(on);
            cleanButton.setAlpha(on ? 1f : 0.45f);
        }
        if (exportButton != null) {
            // Export stays usable while a job is running so a stuck run can
            // still provide its log.
            exportButton.setEnabled(true);
            exportButton.setAlpha(1f);
        }
        if (exploitSpinner != null) {
            exploitSpinner.setEnabled(on);
            exploitSpinner.setAlpha(on ? 1f : 0.5f);
        }
        if (managerSpinner != null) {
            managerSpinner.setEnabled(on);
            managerSpinner.setAlpha(on ? 1f : 0.5f);
        }
        if (langButton != null)
            langButton.setAlpha(1f);
    }

    private void autoRequestShizuku() {
        try {
            if (!Shizuku.pingBinder()) {
                log(s(R.string.shizuku_not_running_start));
                refreshShizukuStatus();
                checkRootStatus();
            } else if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                log(s(R.string.shizuku_granted));
                refreshShizukuStatus();
                checkRootStatus();
            } else {
                log(s(R.string.shizuku_requesting));
                refreshShizukuStatus();
                checkRootStatus();
                Shizuku.requestPermission(REQ_SHIZUKU);
            }
        } catch (Throwable e) {
            log(s(R.string.shizuku_status_check_failed_prefix) + e);
            postShizukuStatus(s(R.string.shizuku_unavailable), ERROR);
            checkRootStatus();
        }
    }

    private void refreshShizukuStatus() {
        if (shizukuStatusView == null)
            return;
        boolean ready;
        boolean granted;
        try {
            ready = Shizuku.pingBinder();
            granted = ready
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable e) {
            postShizukuStatus(s(R.string.shizuku_unavailable), ERROR);
            return;
        }
        if (!ready)
            postShizukuStatus(s(R.string.shizuku_not_running), ERROR);
        else if (!granted)
            postShizukuStatus(s(R.string.shizuku_not_granted), WARN);
        else
            postShizukuStatus(s(R.string.shizuku_granted_status), SUCCESS);
    }

    private void postShizukuStatus(final String text, final int color) {
        runOnUiThread(() -> {
            if (isDestroyed() || shizukuStatusView == null)
                return;
            shizukuStatusView.setText(text);
            shizukuStatusView.setTextColor(color);
        });
    }

    private void checkRootStatus() {
        if (rootStatusView == null)
            return;
        refreshShizukuStatus();
        if (!rootCheckInFlight.compareAndSet(false, true))
            return;
        postRootStatus(s(R.string.root_checking), MUTED, "");
        new Thread(() -> {
            boolean rooted = false;
            String detail = "";
            try {
                boolean shizukuShell;
                try {
                    shizukuShell = ShizukuShell.isAvailable()
                            && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
                } catch (Throwable e) {
                    shizukuShell = false;
                }
                String out = shizukuShell
                        ? ShizukuShell.shell(SU_ID_PROBE_CMD)
                        : localRootProbe();
                if (isRootIdOutput(out)) {
                    rooted = true;
                    String ctx = contextOf(out);
                    detail = ctx.isEmpty() ? "uid=0" : "uid=0 · " + ctx;
                } else if (!shizukuShell && isAnyReceiptFromCurrentBoot(
                        recoveryReceiptFile(), externalRecoveryReceiptFile())) {
                    rooted = true;
                    detail = s(R.string.root_detail_receipt);
                }
                if (rooted)
                    reconcileRecoveryResult();
            } catch (Throwable e) {
                rooted = false;
            }
            final boolean isRooted = rooted;
            final String rootDetail = detail;
            runOnUiThread(() -> {
                rootCheckInFlight.set(false);
                if (isDestroyed() || rootStatusView == null)
                    return;
                if (isRooted)
                    postRootStatus(s(R.string.root_rooted), SUCCESS, rootDetail);
                else
                    postRootStatus(s(R.string.root_not_rooted), ERROR, "");
            });
        }, "rootmygalaxy-root-check").start();
    }

    /** Receipt in the app's private files dir; readable without Shizuku. */
    private File recoveryReceiptFile() {
        try {
            File dir = getFilesDir();
            return dir == null ? null : new File(dir, "root.receipt");
        } catch (Throwable e) {
            return null;
        }
    }

    /** Receipt in the app's external files dir; shell context can write it. */
    private File externalRecoveryReceiptFile() {
        try {
            File dir = getExternalFilesDir(null);
            return dir == null ? null : new File(dir, "root.receipt");
        } catch (Throwable e) {
            return null;
        }
    }

    /** Clears any old receipt and endgame log before a run. */
    private File prepareRecoveryReceipt() {
        File file = recoveryReceiptFile();
        File ext = externalRecoveryReceiptFile();
        try {
            if (ext != null && ext.exists())
                ext.delete();
        } catch (Throwable ignored) {
        }
        if (file == null)
            return null;
        try {
            File dir = getFilesDir();
            if (dir != null) {
                File elog = new File(dir, ENDGAME_LOG_NAME);
                if (elog.exists())
                    elog.delete();
            }
            if (file.exists() && !file.delete())
                return null;
            return file;
        } catch (Throwable e) {
            return null;
        }
    }

    private static boolean isReceiptFromCurrentBoot(File file) {
        if (!hasRecoveryReceipt(file))
            return false;
        long bootWallMs = System.currentTimeMillis() - SystemClock.elapsedRealtime();
        return file.lastModified() >= bootWallMs - 10_000L;
    }

    private static boolean isAnyReceiptFromCurrentBoot(File internal, File external) {
        return isReceiptFromCurrentBoot(internal) || isReceiptFromCurrentBoot(external);
    }

    private static boolean hasAnyRecoveryReceipt(File internal, File external) {
        return hasRecoveryReceipt(internal) || hasRecoveryReceipt(external);
    }

    private static boolean hasRecoveryReceipt(File file) {
        if (file == null || !file.isFile())
            return false;
        try {
            if (file.length() > 4096L)
                return false;
            String text = new String(Files.readAllBytes(file.toPath()),
                    StandardCharsets.UTF_8);
            return text.contains("proof=CVE98260_APP_ROOT_PROOF")
                    || text.contains("proof=CVE99491_APP_ROOT_PROOF");
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Polls for the private receipt written by the 98260 launcher, run.sh
     * (OneSU) or the 99491 endgame; completes immediately when it appears.
     */
    private static boolean waitForRecoveryReceipt(File receipt, File extReceipt,
                                                  long timeoutMs) {
        long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
        for (;;) {
            if (hasAnyRecoveryReceipt(receipt, extReceipt))
                return true;
            if (System.nanoTime() >= deadline)
                return false;
            try {
                Thread.sleep(MODULE_RECOVERY_POLL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    private static boolean isRootIdOutput(String out) {
        return out != null
                && (out.contains("uid=0(") || out.contains("uid=0 "));
    }

    /** Bounded root check used after Shizuku dies during 98260 late-load. */
    private static boolean recoveryRootProbe() {
        try {
            if (ShizukuShell.isAvailable()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
                    && isRootIdOutput(ShizukuShell.shell(SU_ID_PROBE_CMD)))
                return true;
        } catch (Throwable ignored) {
        }
        return isRootIdOutput(localRootProbe());
    }

    /** Upgrades a same-boot unverified or Shizuku-death result once root is proven. */
    private void reconcileRecoveryResult() {
        RunHistory.LastResult last = RunHistory.lastResult(this);
        if (last == null)
            return;
        boolean ambiguous = RunHistory.STATUS_UNVERIFIED.equals(last.status)
                || (RunHistory.STATUS_ERROR.equals(last.status)
                && last.message.startsWith("shizuku_process_died"))
                || (RunHistory.STATUS_FAILED.equals(last.status)
                && "98260".equals(last.exploit));
        if (!ambiguous)
            return;
        if (!"98260".equals(last.exploit) && !"99491".equals(last.exploit))
            return;
        long bootWallMs = System.currentTimeMillis() - SystemClock.elapsedRealtime();
        if (last.time < bootWallMs - 10_000L)
            return;
        RunHistory.saveResult(this, RunHistory.STATUS_DONE, last.exploit,
                last.manager, 0, "");
        log(s(R.string.root_recovered_after_shizuku_stop));
    }

    private static String localRootProbe() {
        try {
            Process p = new ProcessBuilder("/system/bin/su", "-c", "id")
                    .redirectErrorStream(true).start();
            try {
                if (!p.waitFor(3, TimeUnit.SECONDS)) {
                    p.destroy();
                    return "";
                }
            } catch (InterruptedException e) {
                p.destroy();
                Thread.currentThread().interrupt();
                return "";
            }
            StringBuilder sb = new StringBuilder();
            try (InputStream in = p.getInputStream()) {
                byte[] buf = new byte[512];
                int n;
                while ((n = in.read(buf)) > 0)
                    sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
            }
            return sb.toString();
        } catch (Throwable e) {
            return "";
        }
    }

    private void postRootStatus(final String text, final int color, final String detail) {
        runOnUiThread(() -> {
            if (isDestroyed() || rootStatusView == null)
                return;
            rootStatusView.setText(text + (detail.isEmpty() ? "" : "  ·  " + detail));
            rootStatusView.setTextColor(color);
        });
    }

    private static String contextOf(String out) {
        int i = out.indexOf("context=");
        if (i < 0)
            return "";
        String s = out.substring(i + 8).trim();
        int end = s.indexOf('\n');
        if (end >= 0)
            s = s.substring(0, end);
        int sp = s.indexOf(' ');
        if (sp >= 0)
            s = s.substring(0, sp);
        return s.trim();
    }

    private void requestOneClick() {
        if (!profileLoadDone) {
            log(s(R.string.loading_profiles_wait));
            return;
        }
        if (JobController.isActive()) {
            log(s(R.string.job_already_running_wait));
            return;
        }
        if (activeProfile == null) {
            if (profilesError != null) {
                log(s(R.string.profile_error_prefix) + profilesError);
                log(s(R.string.aborted_invalid_profile));
            } else {
                String running = System.getProperty("os.version", "?");
                log(s(R.string.kernel_mismatch_prefix) + running);
                log(s(R.string.unsupported_kernel_supported)
                        + (profiles != null ? profiles.supportedReleasesText() : "?")
                        + s(R.string.aborted_suffix));
            }
            return;
        }
        final String mode = selectedExploit();
        KernelProfiles.ExploitProfile ep = activeProfile.exploit(mode);
        if (ep == null) {
            log(s(R.string.no_profile_for_exploit, mode));
            return;
        }
        if (!ep.verified) {
            log(s(R.string.unverified_profile_log, mode));
            new AlertDialog.Builder(this)
                    .setTitle(s(R.string.unverified_profile_title))
                    .setMessage(s(R.string.unverified_profile_message, mode))
                    .setPositiveButton(s(R.string.action_continue),
                            (d, w) -> requestOneClickAfterProfileCheck())
                    .setNegativeButton(s(R.string.action_cancel),
                            (d, w) -> log(s(R.string.cancelled_unverified)))
                    .show();
            return;
        }
        requestOneClickAfterProfileCheck();
    }

    private void requestOneClickAfterProfileCheck() {
        if (is99491()) {
            String mgr = resolve99491Manager();
            if (mgr == null) {
                log(s(R.string.needs_manager_99491,
                        zh() ? Managers.NAMES_ZH : Managers.NAMES_EN));
                for (String p : Managers.PKGS) {
                    String v = managerVersion(p);
                    if (v != null)
                        log(s(R.string.installed_manager_version, p, v));
                }
                log(s(R.string.install_matching_manager));
                return;
            }
        }
        try {
            if (!Shizuku.pingBinder()) {
                log(s(R.string.shizuku_not_running_adb));
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                startOneClickThread();
            } else {
                pendingOneClick = true;
                log(s(R.string.shizuku_requesting));
                Shizuku.requestPermission(REQ_SHIZUKU);
            }
        } catch (Throwable e) {
            log(s(R.string.shizuku_check_failed_prefix) + e);
        }
    }

    private String selectedManagerPkg() {
        int pos = managerSpinner != null ? managerSpinner.getSelectedItemPosition() : 0;
        if (pos < 0 || pos >= Managers.UI_PKGS.length)
            return Managers.AUTO;
        return Managers.UI_PKGS[pos];
    }

    private String selectedFlavor99491() {
        int pos = managerSpinner != null ? managerSpinner.getSelectedItemPosition() : 0;
        if (pos < 0 || pos >= Managers.UI_FLAVORS.length)
            pos = 0;
        return Managers.UI_FLAVORS[pos];
    }

    private void startOneClickThread() {
        final String mode = selectedExploit();
        String resolved = "99491".equals(mode) ? resolve99491Manager() : selectedManagerPkg();
        final String mgrPkg = resolved != null ? resolved : selectedManagerPkg();
        final KernelProfiles profilesNow = profiles;
        final KernelProfiles.Profile profileNow = activeProfile;
        final String flavor99491 = "99491".equals(mode) ? selectedFlavor99491() : "";
        boolean started = JobController.start(this, JobController.Kind.RUN,
                "rootmygalaxy-oneclick", () -> {
                    boolean failed = false;
                    boolean runStarted = false;
                    File receipt = prepareRecoveryReceipt();
                    File extReceipt = externalRecoveryReceiptFile();
                    try {
                        RunHistory.saveResult(this, RunHistory.STATUS_RUNNING,
                                mode, mgrPkg, -1, "");
                        log(s(R.string.log_root_start, mode, mgrPkg));
                        AssetDeployer.deploy(this, profilesNow, profileNow, mode);
                        String so = AssetDeployer.magicSoPath(this);
                        if (!shellReadable(so)) {
                            String fb = AssetDeployer.WORK + "/libmagicroot.so";
                            if (shellReadable(fb))
                                so = fb;
                            else
                                throw new IllegalStateException("Missing native library " + so);
                        }
                        StringBuilder env = new StringBuilder();
                        env.append("CVE_MANAGER_PKG=").append(ShizukuShell.shellQuote(mgrPkg))
                                .append(" CVE_EXPLOIT_MODE=").append(ShizukuShell.shellQuote(mode));
                        if (profileNow != null && profilesNow != null) {
                            env.append(" CVE_PROFILE_ENV=")
                                    .append(ShizukuShell.shellQuote(AssetDeployer.WORK + "/"
                                            + profilesNow.envAssetPath(profileNow)));
                        }
                        if (receipt != null)
                            env.append(" CVE_RECEIPT_FILE=")
                                    .append(ShizukuShell.shellQuote(receipt.getAbsolutePath()));
                        if (extReceipt != null)
                            env.append(" CVE_RECEIPT_FILE_EXTERNAL=")
                                    .append(ShizukuShell.shellQuote(
                                            extReceipt.getAbsolutePath()));
                        if ("99491".equals(mode)) {
                            env.append(" CVE_KSU_MANAGER=").append(ShizukuShell.shellQuote(mgrPkg));
                            env.append(" CVE99491_MANAGER=").append(ShizukuShell.shellQuote(mgrPkg));
                            env.append(" CVE99491_FLAVOR=").append(ShizukuShell.shellQuote(flavor99491));
                            Integer appid = managerAppId(mgrPkg);
                            if (appid != null)
                                env.append(" CVE_KSU_MANAGER_APPID=").append(appid);
                            String lib = managerKsudLib(mgrPkg);
                            if (lib != null && !lib.isEmpty())
                                env.append(" CVE_KSU_MANAGER_LIB=")
                                        .append(ShizukuShell.shellQuote(lib));
                        }
                        String resultPath = AssetDeployer.WORK + "/" + RUN_RESULT;
                        String cmd = "rm -f " + ShizukuShell.shellQuote(resultPath)
                                + "; cd " + ShizukuShell.shellQuote(AssetDeployer.WORK)
                                + " || exit 9; " + env + " sh run.sh "
                                + ShizukuShell.shellQuote(so) + " 2>&1";
                        Process p = ShizukuShell.shellProcess(cmd);
                        runStarted = true;
                        try (BufferedReader r = new BufferedReader(
                                new InputStreamReader(p.getInputStream(), "UTF-8"))) {
                            String line;
                            while ((line = r.readLine()) != null)
                                JobController.appendRunLine(line);
                        }
                        int rc = p.waitFor();
                        boolean receiptReady = receipt != null
                                && hasAnyRecoveryReceipt(receipt, extReceipt);
                        String resultText = "";
                        if (!receiptReady) {
                            try {
                                resultText = ShizukuShell.shell("cat " + ShizukuShell.shellQuote(
                                        resultPath) + " 2>/dev/null");
                            } catch (Throwable ignored) {
                            }
                        }
                        String result = resultField(resultText, "result");
                        String usedManager = resultField(resultText, "manager");
                        if ("done".equals(result) && rc == 0) {
                            log(s(R.string.root_done));
                            try {
                                // Bounded probe: a manager-side su prompt must not
                                // block the job thread after root already succeeded.
                                String id = ShizukuShell.shell(SU_ID_PROBE_CMD).trim();
                                if (!id.isEmpty()) log("su -c id: " + id);
                            } catch (Throwable ignored) {
                            }
                            String target = usedManager.isEmpty() ? mgrPkg : usedManager;
                            RunHistory.saveResult(this, RunHistory.STATUS_DONE,
                                    mode, target, 0, "");
                            launchManager(target);
                        } else if ("parked".equals(result)) {
                            RunHistory.saveResult(this, RunHistory.STATUS_PARKED, mode,
                                    usedManager.isEmpty() ? mgrPkg : usedManager,
                                    rc, "parked_zombie");
                            log(s(R.string.root_failed_parked));
                            failed = true;
                        } else if (receiptReady) {
                            // The receipt holds this run's proof even though the
                            // shell result was lost; do not report a false failure.
                            finishFromReceipt(mode,
                                    usedManager.isEmpty() ? mgrPkg : usedManager);
                        } else if ("98260".equals(mode) && recoveryRootProbe()) {
                            // The module is live even though run.sh reported a
                            // failure before the payload printed its proof.
                            log(s(R.string.root_recovered_by_probe));
                            finishFromReceipt(mode,
                                    usedManager.isEmpty() ? mgrPkg : usedManager);
                        } else {
                            RunHistory.saveResult(this, RunHistory.STATUS_FAILED, mode,
                                    usedManager.isEmpty() ? mgrPkg : usedManager,
                                    rc, result.isEmpty() ? "failed" : result);
                            log(s(R.string.root_failed) + " rc=" + rc);
                            failed = true;
                        }
                    } catch (Throwable e) {
                        boolean recovered = false;
                        String failure = RunFailure.describe(e);
                        boolean shizukuDied =
                                "shizuku_process_died".equals(RunFailure.codeOf(e));
                        if (runStarted && receipt != null) {
                            log(s(R.string.module_recovery_wait));
                            long receiptTimeoutMs;
                            if ("99491".equals(mode))
                                receiptTimeoutMs = MODULE_RECOVERY_TIMEOUT_99491_MS;
                            else {
                                // "auto" is resolved by run.sh; use the installed
                                // manager's flavor so OneSU gets its full late-load
                                // receipt window instead of the short default.
                                String timeoutPkg = Managers.AUTO.equals(mgrPkg)
                                        ? resolveManagerPkg(Managers.AUTO) : mgrPkg;
                                if ("onesu".equals(Managers.flavorOfPackage(timeoutPkg)))
                                    receiptTimeoutMs = MODULE_RECOVERY_TIMEOUT_ONSU_MS;
                                else
                                    receiptTimeoutMs = MODULE_RECOVERY_TIMEOUT_MS;
                            }
                            if (waitForRecoveryReceipt(receipt, extReceipt,
                                                       receiptTimeoutMs)) {
                                recovered = true;
                                finishFromReceipt(mode, mgrPkg);
                            } else if (shizukuDied && "98260".equals(mode)
                                    && recoveryRootProbe()) {
                                recovered = true;
                                log(s(R.string.root_recovered_after_shizuku_stop));
                                finishFromReceipt(mode, mgrPkg);
                            }
                        }
                        if (!recovered) {
                            if (shizukuDied && "98260".equals(mode)) {
                                RunHistory.saveResult(this,
                                        RunHistory.STATUS_UNVERIFIED,
                                        mode, mgrPkg, -1, failure);
                                log(s(R.string.root_unverified_after_shizuku_stop));
                                log(failure);
                            } else {
                                failed = true;
                                RunHistory.saveResult(this, RunHistory.STATUS_ERROR,
                                        mode, mgrPkg, -1, failure);
                                // Log before exporting so the exported log includes the error.
                                log(s(R.string.run_failed_prefix) + failure);
                            }
                        }
                    } finally {
                        exportLogToSdcard();
                        if (failed)
                            runOnUiThread(this::showDiagnosticsDialog);
                        runOnUiThread(this::checkRootStatus);
                    }
                });
        if (!started) {
            log(s(R.string.job_already_running_retry));
            return;
        }
        runOnUiThread(this::applyJobState);
    }

    /** Marks the run done from the app receipt when the shell result was lost. */
    private void finishFromReceipt(String mode, String mgrPkg) {
        String used = Managers.AUTO.equals(mgrPkg)
                ? resolveManagerPkg(Managers.AUTO) : mgrPkg;
        if (used == null || used.isEmpty())
            used = mgrPkg;
        RunHistory.saveResult(this, RunHistory.STATUS_DONE, mode, used, 0, "");
        log(s(R.string.root_done));
        launchManager(used);
    }

    private boolean managerInstalled(String pkg) {
        try {
            return getPackageManager().getLaunchIntentForPackage(pkg) != null;
        } catch (Throwable e) {
            return false;
        }
    }

    private String managerVersion(String pkg) {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(pkg, 0);
            return (pi.versionName == null ? "?" : pi.versionName)
                    + " (" + pi.getLongVersionCode() + ")";
        } catch (Throwable e) {
            return null;
        }
    }

    private boolean isFlavorPkg(String pkg, String flavor) {
        try {
            if (!Managers.isPackageOfFlavor(flavor, pkg))
                return false;
            PackageInfo pi = getPackageManager().getPackageInfo(pkg, 0);
            String vn = pi.versionName == null ? "" : pi.versionName;
            String mv = vn.replaceFirst("^[vV]", "");
            return Managers.versionMatches(flavor, mv, pi.getLongVersionCode());
        } catch (Throwable e) {
            return false;
        }
    }

    private String installedPkgForFlavor(String flavor) {
        for (String pkg : Managers.packagesOf(flavor)) {
            if (managerInstalled(pkg) && isFlavorPkg(pkg, flavor))
                return pkg;
        }
        return null;
    }

    /** Installed manager package for the selected 99491 row/auto, or null. */
    private String resolve99491Manager() {
        String flavor = selectedFlavor99491();
        if (!Managers.AUTO.equals(flavor))
            return installedPkgForFlavor(flavor);
        for (String f : Managers.FLAVORS) {
            String pkg = installedPkgForFlavor(f);
            if (pkg != null)
                return pkg;
        }
        return null;
    }

    private String managerKsudLib(String pkg) {
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, 0);
            if (ai.nativeLibraryDir != null) {
                File f = new File(ai.nativeLibraryDir, "libksud.so");
                if (f.isFile())
                    return f.getAbsolutePath();
            }
            if (ai.sourceDir != null) {
                File base = new File(ai.sourceDir).getParentFile();
                if (base != null) {
                    for (String abi : new String[]{"arm64", "arm64-v8a"}) {
                        File f = new File(new File(base, "lib/" + abi), "libksud.so");
                        if (f.isFile())
                            return f.getAbsolutePath();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private Integer managerAppId(String pkg) {
        try {
            return getPackageManager().getApplicationInfo(pkg, 0).uid % 100000;
        } catch (Throwable e) {
            return null;
        }
    }

    private String resolveManagerPkg(String requested) {
        if (requested != null && !requested.isEmpty() && !Managers.AUTO.equals(requested)) {
            if (managerInstalled(requested))
                return requested;
            // The selected package may be a .pr build or use an old/alias name.
            String flavor = Managers.flavorOfPackage(requested);
            if (flavor != null) {
                for (String p : Managers.packagesOf(flavor)) {
                    if (managerInstalled(p))
                        return p;
                }
            }
            return requested;
        }
        for (String p : Managers.ALIASES) {
            if (managerInstalled(p))
                return p;
        }
        return null;
    }

    private void launchManager(String requestedPkg) {
        final String pkg = resolveManagerPkg(requestedPkg);
        if (pkg == null || pkg.isEmpty()) {
            log(s(R.string.no_manager_to_open));
            return;
        }
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            Throwable lastErr = null;
            try {
                Intent intent = getPackageManager().getLaunchIntentForPackage(pkg);
                if (intent != null) {
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                            | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
                    startActivity(intent);
                    log(s(R.string.opened_manager, pkg));
                    return;
                }
            } catch (Throwable e) {
                lastErr = e;
            }
            // Package visibility or intent resolution can still fail; start it
            // through the Shizuku shell (uid 2000), the same way adb shell does.
            final Throwable firstErr = lastErr;
            new Thread(() -> launchManagerViaShell(pkg, firstErr),
                    "rootmygalaxy-launch").start();
        }, 900);
    }

    private void launchManagerViaShell(String pkg, Throwable firstErr) {
        String detail = "";
        try {
            String out = ShizukuShell.shell("monkey -p " + ShizukuShell.shellQuote(pkg)
                    + " -c android.intent.category.LAUNCHER 1 2>&1");
            if (out.contains("Events injected")) {
                log(s(R.string.opened_manager, pkg));
                return;
            }
            detail = out.trim();
        } catch (Throwable e) {
            detail = String.valueOf(e);
        }
        try {
            String comp = ShizukuShell.shell("cmd package resolve-activity --brief "
                    + ShizukuShell.shellQuote(pkg) + " 2>/dev/null | tail -n 1").trim();
            if (comp.contains("/")) {
                String out = ShizukuShell.shell("am start -a android.intent.action.MAIN"
                        + " -c android.intent.category.LAUNCHER -n "
                        + ShizukuShell.shellQuote(comp) + " 2>&1");
                if (!out.contains("Error") && !out.contains("Exception")
                        && !out.contains("Permission Denial")) {
                    log(s(R.string.opened_manager, pkg));
                    return;
                }
                detail = out.trim();
            }
        } catch (Throwable e) {
            detail = String.valueOf(e);
        }
        log(s(R.string.could_not_open_manager, pkg)
                + (detail.isEmpty() ? "" : " — " + detail)
                + (firstErr != null ? " (" + firstErr + ")" : ""));
    }

    private void startClean() {
        boolean started = JobController.start(this, JobController.Kind.CLEAN,
                "rootmygalaxy-clean", () -> {
                    boolean failed = false;
                    try {
                        RunHistory.saveResult(this, RunHistory.STATUS_RUNNING,
                                "clean", "", -1, "");
                        log(s(R.string.cleaning));
                        log(AssetDeployer.runClean(this));
                        RunHistory.saveResult(this, RunHistory.STATUS_CLEAN_OK,
                                "clean", "", 0, "");
                    } catch (Throwable e) {
                        failed = true;
                        String failure = RunFailure.describe(e);
                        RunHistory.saveResult(this, RunHistory.STATUS_CLEAN_FAILED,
                                "clean", "", -1, failure);
                        log(s(R.string.clean_failed_prefix) + failure);
                    } finally {
                        if (failed)
                            runOnUiThread(this::showDiagnosticsDialog);
                        runOnUiThread(this::checkRootStatus);
                    }
                });
        if (!started) {
            log(s(R.string.job_already_running_retry));
            return;
        }
        runOnUiThread(this::applyJobState);
    }

    // ---------- Logging ----------

    private String localizedResultStatus(String status) {
        int res;
        if (RunHistory.STATUS_DONE.equals(status))
            res = R.string.result_status_done;
        else if (RunHistory.STATUS_PARKED.equals(status))
            res = R.string.result_status_parked;
        else if (RunHistory.STATUS_UNVERIFIED.equals(status))
            res = R.string.result_status_unverified;
        else if (RunHistory.STATUS_ERROR.equals(status))
            res = R.string.result_status_error;
        else if (RunHistory.STATUS_CLEAN_OK.equals(status))
            res = R.string.result_status_clean_ok;
        else if (RunHistory.STATUS_CLEAN_FAILED.equals(status))
            res = R.string.result_status_clean_failed;
        else if (RunHistory.STATUS_RUNNING.equals(status))
            res = R.string.result_status_running;
        else
            res = R.string.result_status_failed;
        return s(res);
    }

    private void logLastResult() {
        RunHistory.LastResult last = RunHistory.lastResult(this);
        if (last == null)
            return;
        StringBuilder detail = new StringBuilder();
        if (!last.exploit.isEmpty())
            detail.append("exploit=").append(last.exploit).append(' ');
        if (!last.manager.isEmpty())
            detail.append("manager=").append(last.manager).append(' ');
        if (last.rc >= 0)
            detail.append("rc=").append(last.rc).append(' ');
        detail.append(new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                .format(new Date(last.time)));
        if (!last.message.isEmpty())
            detail.append(" · ").append(last.message);
        log(s(R.string.last_result_log, localizedResultStatus(last.status),
                detail.toString()));
    }

    private void log(String s) {
        JobController.log(s);
    }

    private void syncLogsFromController() {
        if (logList == null || logAdapter == null)
            return;
        logLines.clear();
        logLines.addAll(JobController.lines());
        logAdapter.notifyDataSetChanged();
        if (!logLines.isEmpty())
            logList.setSelection(logLines.size() - 1);
    }

    private void exportLogToSdcard() {
        if (!ShizukuShell.isAvailable()) {
            log(s(R.string.export_skipped_shizuku));
            return;
        }
        final String uiLog = joinLines(JobController.lines());
        new Thread(() -> {
            try {
                StringBuilder all = new StringBuilder();
                for (String[] log : Diagnostics.RAW_LOGS) {
                    appendShellLog(all, log[0], log[1]);
                }
                all.append("===== UI log =====\n").append(uiLog);
                byte[] data = Diagnostics.redact(all.toString())
                        .getBytes(StandardCharsets.UTF_8);
                ShizukuShell.ExecResult result = ShizukuShell.exec(
                        "cat > /sdcard/rootmygalaxy.log",
                        out -> out.write(data),
                        ShizukuShell.SHELL_TIMEOUT_MS, "log export");
                if (result.rc == 0)
                    log(s(R.string.export_done));
                else
                    log(s(R.string.export_failed_rc_prefix) + result.rc);
            } catch (Throwable e) {
                if (!ShizukuShell.isAvailable())
                    log(s(R.string.export_skipped_shizuku));
                else
                    log(s(R.string.export_failed_prefix) + e);
            }
        }, "rootmygalaxy-export").start();
    }

    private static void appendShellLog(StringBuilder all, String name, String path) {
        try {
            String raw = ShizukuShell.shell("cat " + ShizukuShell.shellQuote(path)
                    + " 2>/dev/null");
            if (raw != null && !raw.isEmpty())
                all.append("===== raw ").append(name).append(" =====\n").append(raw);
        } catch (Throwable ignored) {
        }
    }

    private static String resultField(String text, String key) {
        for (String line : text.split("\n")) {
            int eq = line.indexOf('=');
            if (eq > 0 && line.substring(0, eq).trim().equals(key))
                return line.substring(eq + 1).trim();
        }
        return "";
    }

    private static boolean shellReadable(String path) throws Exception {
        return ShizukuShell.shell("test -r " + ShizukuShell.shellQuote(path)
                + " && echo OK || echo MISSING").contains("OK");
    }

    private static String joinLines(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (String line : lines)
            sb.append(line).append('\n');
        return sb.toString();
    }

    private void showDiagnosticsDialog() {
        if (!diagnosticsInFlight.compareAndSet(false, true))
            return;
        final Context app = getApplicationContext();
        final List<String> uiLog = JobController.lines();
        new Thread(() -> {
            String report;
            try {
                report = Diagnostics.redact(Diagnostics.build(app, uiLog));
            } catch (Throwable e) {
                report = "diagnostics failed: " + e;
            }
            final String text = report;
            runOnUiThread(() -> {
                diagnosticsInFlight.set(false);
                if (isDestroyed())
                    return;
                showDiagnosticsDialogUi(text);
            });
        }, "rootmygalaxy-diagnostics").start();
    }

    private void showDiagnosticsDialogUi(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(11f);
        view.setTypeface(Typeface.MONOSPACE);
        view.setTextColor(INK);
        view.setTextIsSelectable(true);
        view.setPadding(dp(14), dp(8), dp(14), dp(8));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(view);
        new AlertDialog.Builder(this)
                .setTitle(s(R.string.diagnostics_title))
                .setView(scroll)
                .setPositiveButton(s(R.string.action_copy),
                        (d, w) -> copyDiagnostics(text))
                .setNeutralButton(s(R.string.action_share),
                        (d, w) -> shareDiagnostics(text))
                .setNegativeButton(s(R.string.action_close), null)
                .show();
    }

    private boolean copyToClipboard(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null)
            return false;
        cm.setPrimaryClip(ClipData.newPlainText(label, text));
        return true;
    }

    private void copyDiagnostics(String text) {
        if (copyToClipboard("Root My Galaxy diagnostics", text)) {
            Toast.makeText(this, s(R.string.diagnostics_copied),
                    Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, s(R.string.clipboard_unavailable),
                    Toast.LENGTH_SHORT).show();
        }
    }

    private void shareDiagnostics(String text) {
        try {
            Intent send = new Intent(Intent.ACTION_SEND)
                    .setType("text/plain")
                    .putExtra(Intent.EXTRA_SUBJECT, s(R.string.diagnostics_title))
                    .putExtra(Intent.EXTRA_TEXT, text);
            startActivity(Intent.createChooser(send, s(R.string.action_share)));
        } catch (Throwable e) {
            log(s(R.string.diagnostics_share_failed_prefix) + e);
        }
    }

    private void copyUiLog() {
        List<String> lines = JobController.lines();
        if (lines.isEmpty()) {
            Toast.makeText(this, s(R.string.log_empty), Toast.LENGTH_SHORT).show();
            return;
        }
        if (!copyToClipboard("Root My Galaxy log",
                Diagnostics.redact(joinLines(lines)))) {
            Toast.makeText(this, s(R.string.clipboard_unavailable),
                    Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(this, s(R.string.copied_lines, lines.size()),
                Toast.LENGTH_SHORT).show();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private final class LogAdapter extends BaseAdapter {
        @Override public int getCount() { return logLines.size(); }

        @Override public Object getItem(int position) { return logLines.get(position); }

        @Override public long getItemId(int position) { return position; }

        @Override public View getView(int position, View convertView, ViewGroup parent) {
            TextView tv;
            if (convertView instanceof TextView) {
                tv = (TextView) convertView;
            } else {
                tv = new TextView(MainActivity.this);
                tv.setTextSize(11.5f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setBackgroundColor(Color.TRANSPARENT);
                tv.setIncludeFontPadding(false);
                tv.setPadding(dp(4), dp(2), dp(4), dp(2));
                tv.setTextIsSelectable(true);
                tv.setLayoutParams(new AbsListView.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
            }
            String line = logLines.get(position);
            tv.setText(line);
            int color = LOG_TEXT;
            String u = line.toUpperCase(Locale.US);
            if (u.contains("FAIL") || u.contains("ERROR") || u.contains("MISMATCH")
                    || u.contains("ABORT") || u.contains("[-]")
                    || line.contains("失敗") || line.contains("錯誤")
                    || line.contains("不符") || line.contains("已中止")
                    || line.contains("無法")) {
                color = LOG_ERROR;
            } else if (u.contains("DONE") || u.contains("COMPLETE")
                    || u.contains("KSU_CHAIN_OK") || u.contains("SU -C ID")
                    || u.contains("GRANTED") || u.contains("READY")
                    || line.contains("完成") || line.contains("已就緒")
                    || line.contains("已授予") || line.contains("已開啟")) {
                color = LOG_SUCCESS;
            } else if (u.contains("[+]") || u.contains("===")) {
                color = LOG_HIGHLIGHT;
            }
            tv.setTextColor(color);
            return tv;
        }
    }
}
