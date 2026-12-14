import os, shutil, subprocess

def _check_bin(name):
    path = shutil.which(name)
    return f"Installed (`{path}`)" if path else "Not installed in current runner (Termux/Kali ready)"

def tool_41_jadx_decompiler():
    return f"JADX CLI Status: {_check_bin('jadx')}"

def tool_42_apktool_resource():
    return f"APKTool CLI Status: {_check_bin('apktool')}"

def tool_43_dex2jar_inspector():
    return f"Dex2Jar CLI Status: {_check_bin('d2j-dex2jar')}"

def tool_44_adb_device_auditor():
    if shutil.which("adb"):
        out = subprocess.check_output(["adb", "devices"], timeout=5, text=True).strip().splitlines()
        return f"ADB Active | Connected Devices: `{out[1:] if len(out) > 1 else ['None']}`"
    return "ADB Binary: Not installed in current runner"

def tool_45_drozer_surface_auditor():
    return f"Drozer IPC Audit Framework: {_check_bin('drozer')}"

def tool_46_proxydroid_traffic_auditor():
    proxy = os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or "Direct (No MITM proxy env set)"
    return f"Environment Traffic Proxy Setting: `{proxy}`"

def run_cat7(_target=None):
    tasks = [
        ("#41 JADX Decompiler Wrapper", tool_41_jadx_decompiler),
        ("#42 APKTool Manifest & Resource Unpacker", tool_42_apktool_resource),
        ("#43 Dex2Jar Bytecode Inspector", tool_43_dex2jar_inspector),
        ("#44 ADB Device & Debug Auditor", tool_44_adb_device_auditor),
        ("#45 Drozer Exported Component Auditor", tool_45_drozer_surface_auditor),
        ("#46 ProxyDroid / MITM Traffic Auditor", tool_46_proxydroid_traffic_auditor),
    ]
    lines = ["## 📱 Category 7: Android Reverse Engineering & Audit (Tools #41–#46)"]
    for name, fn in tasks:
        try:
            lines.append(f"- **{name}:** {fn()}")
        except Exception as e:
            lines.append(f"- **{name}:** Info/Skip (`{e}`)")
    return "\n".join(lines) + "\n"
