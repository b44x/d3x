"""Data-flow analysis on small hand-written classes shaped like JADX output."""

from __future__ import annotations

from pathlib import Path

import pytest

from d3x_core.domain.entities import AppPackage, Severity
from d3x_core.services.taint import Flow, find_flows, flows_to_findings

PKG = "com/example/vuln"


def _flows(package: AppPackage, tmp_path: Path, files: dict[str, str]) -> list[Flow]:
    for name, body in files.items():
        path = tmp_path / PKG / f"{name}.java"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"package com.example.vuln;\n\n{body}\n")
    flows, stats = find_flows(package, tmp_path, list(tmp_path.rglob("*.java")))
    assert stats.errors == 0
    return flows


def _rules(flows: list[Flow]) -> dict[str, Flow]:
    return {f.sink.rule: f for f in flows}


ACTIVITY = """
public class DeepLinkActivity extends Activity {
    private String pending;

    protected void onCreate(Bundle bundle) {
        Intent intent = getIntent();
        String url = intent.getStringExtra("url");
        this.webView.loadUrl(url);
        int id = Integer.parseInt(intent.getStringExtra("id"));
        this.db.rawQuery("SELECT * FROM t WHERE id=" + id, null);
        Intent next = (Intent) intent.getParcelableExtra("next");
        startActivity(next);
        startActivity(new Intent(this, MainActivity.class).putExtra("u", url));
        this.pending = intent.getData().getLastPathSegment();
        save(url);
    }

    private void save(String name) {
        File f = new File(getFilesDir(), name);
    }

    protected void onResume() {
        this.db.execSQL("DELETE FROM t WHERE name='" + this.pending + "'");
    }
}
"""


def test_activity_flows_with_trace(package: AppPackage, tmp_path: Path) -> None:
    flows = _rules(_flows(package, tmp_path, {"DeepLinkActivity": ACTIVITY}))
    assert set(flows) == {"D3X-FLOW-WEB", "D3X-FLOW-REDIRECT", "D3X-FLOW-PATH", "D3X-FLOW-SQL"}

    web = flows["D3X-FLOW-WEB"]
    assert web.component == "com.example.vuln.DeepLinkActivity"
    assert web.trace[0].note.startswith("Intent sent by another app")
    assert "loadUrl(url)" in web.trace[-1].code and web.line == web.trace[-1].line

    # parseInt sanitises the id; only the field written in onCreate and read in onResume reaches SQL.
    sql = flows["D3X-FLOW-SQL"]
    assert "execSQL" in sql.code and any("pending" in s.note for s in sql.trace)

    # Only the nested Intent is a redirection; forwarding data inside an explicit Intent is not.
    assert "startActivity(next)" in flows["D3X-FLOW-REDIRECT"].code
    assert any("passed to save()" in s.note for s in flows["D3X-FLOW-PATH"].trace)


def test_receiver_command_injection_is_critical(package: AppPackage, tmp_path: Path) -> None:
    receiver = """
public class PushReceiver extends BroadcastReceiver {
    public void onReceive(Context context, Intent intent) {
        String cmd = intent.getStringExtra("cmd");
        if (cmd.startsWith("sync")) {
            Runtime.getRuntime().exec("sh -c " + cmd);
        }
    }
}
"""
    [finding] = flows_to_findings(_flows(package, tmp_path, {"PushReceiver": receiver}))
    assert finding.rule_id == "D3X-FLOW-CMD" and finding.severity is Severity.CRITICAL
    assert finding.trace[0].note == "broadcast sent by another app"
    assert finding.cwe == "CWE-78" and finding.component == "com.example.vuln.PushReceiver"


def test_provider_arguments_and_selection(package: AppPackage, tmp_path: Path) -> None:
    provider = """
public class DataProvider extends ContentProvider {
    public ParcelFileDescriptor openFile(Uri uri, String mode) {
        File file = new File(getContext().getFilesDir(), uri.getLastPathSegment());
        return ParcelFileDescriptor.open(file, 268435456);
    }

    public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) {
        return this.helper.getReadableDatabase().rawQuery("SELECT * FROM notes WHERE " + selection, args);
    }
}
"""
    findings = {f.rule_id: f for f in flows_to_findings(_flows(package, tmp_path, {"DataProvider": provider}))}
    assert findings["D3X-FLOW-PATH"].severity is Severity.HIGH
    sql = findings["D3X-FLOW-SQL"]
    assert sql.severity is Severity.MEDIUM and "setStrict" in sql.description


def test_async_task_across_files(package: AppPackage, tmp_path: Path) -> None:
    activity = """
public class DeepLinkActivity extends Activity {
    protected void onCreate(Bundle bundle) {
        new Download().execute(getIntent().getDataString());
    }
}
"""
    task = """
public class Download extends AsyncTask<String, Void, String> {
    protected String doInBackground(String... strArr) {
        URL url = new URL(strArr[0]);
        return null;
    }
}
"""
    [flow] = _flows(package, tmp_path, {"DeepLinkActivity": activity, "Download": task})
    assert flow.sink.rule == "D3X-FLOW-URL" and flow.file == f"{PKG}/Download.java"
    assert flow.component == "com.example.vuln.DeepLinkActivity"
    # Source and execute() share a line, so they are one step; the sink is in the other file.
    assert [s.file.rsplit("/", 1)[-1] for s in flow.trace] == ["DeepLinkActivity.java", "Download.java"]


def test_javascript_interface_and_guarded_component(package: AppPackage, tmp_path: Path) -> None:
    bridge = """
public class Bridge {
    @JavascriptInterface
    public void run(String script) {
        Runtime.getRuntime().exec(script);
    }
}
"""
    guarded = """
public class SafeService extends Service {
    public int onStartCommand(Intent intent, int flags, int id) {
        Runtime.getRuntime().exec(intent.getStringExtra("cmd"));
        return 1;
    }
}
"""
    [flow] = _flows(package, tmp_path, {"Bridge": bridge, "SafeService": guarded})
    assert flow.file.endswith("Bridge.java") and flow.component is None
    assert "JavaScript" in flow.trace[0].note


@pytest.mark.parametrize(
    "body",
    [
        "public class DeepLinkActivity extends Activity { void f() { /* jadx: method dump skipped */ ",
        "public class DeepLinkActivity { void f() { String s = getIntent(; this.w.loadUrl(s); } }",
        "",
    ],
)
def test_broken_decompiler_output_does_not_crash(package: AppPackage, tmp_path: Path, body: str) -> None:
    _flows(package, tmp_path, {"DeepLinkActivity": body})
