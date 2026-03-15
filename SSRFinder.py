# -*- coding: utf-8 -*-
# Burp Suite SSRFinder Plugin
# Jython 2.7 compatible
#
# Features:
#   - Domain mode: {counter}.callback_domain to distinguish requests
#   - IP mode: http://callback_ip/{counter} to distinguish requests
#   - Request/Response logging with message editor
#   - Domain whitelist/blacklist for scan scope control
#   - URL/Form/JSON parameter scanning

from burp import (IBurpExtender, IHttpListener, ITab,
                  IMessageEditorController, IParameter)
from java.awt import BorderLayout, FlowLayout, Color, Font, Dimension
from javax.swing import (JPanel, JLabel, JTextField, JButton, JTable,
                         JScrollPane, JSplitPane, JTabbedPane,
                         SwingUtilities, BorderFactory, JOptionPane,
                         ListSelectionModel, BoxLayout,
                         JRadioButton, ButtonGroup)
from javax.swing.table import AbstractTableModel
from javax.swing.event import ListSelectionListener
from java.lang import Runnable
import re
import json
import copy
import threading
import time


class BurpExtender(IBurpExtender, IHttpListener, ITab, IMessageEditorController):

    SSRF_PARAM_NAMES = set([
        'url', 'uri', 'link', 'src', 'href', 'path',
        'redirect', 'redirect_url', 'redirect_uri', 'redirecturl', 'redir',
        'target', 'dest', 'destination', 'rurl', 'ruri',
        'site', 'website', 'domain', 'host', 'hostname',
        'callback', 'return', 'return_url', 'returnurl',
        'next', 'continue', 'goto', 'go', 'to',
        'feed', 'rss', 'xml', 'data',
        'reference', 'ref', 'page', 'view',
        'load', 'fetch', 'request', 'proxy', 'forward',
        'image', 'img', 'icon', 'logo', 'avatar',
        'source', 'content', 'document',
        'download', 'open', 'show',
        'api', 'endpoint', 'service', 'server',
        'resource', 'file', 'include', 'require',
        'from_url', 'imageurl', 'image_url',
        'share', 'out', 'ret', 'ping', 'webhook',
        'uri_path', 'base', 'origin', 'location',
    ])

    # --- Value-based SSRF detection patterns ---

    # Strict email (full match) — used to EXCLUDE false positives
    RE_EMAIL = re.compile(
        r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$')

    # Any scheme URL: http(s), ftp, gopher, dict, file, ldap, tftp …
    RE_SCHEME_URL = re.compile(
        r'^[a-zA-Z][a-zA-Z0-9+.\-]*://', re.IGNORECASE)

    # Protocol-relative: //host/path
    RE_PROTO_RELATIVE = re.compile(r'^//[^/\s]')

    # UNC path: \\host\share (NTLM relay / SMB SSRF)
    RE_UNC_PATH = re.compile(r'^\\\\[a-zA-Z0-9]')

    # IPv4 with optional :port and /path
    RE_IPV4 = re.compile(
        r'^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?([/?#]|$)')

    # Bracketed IPv6 with optional :port
    RE_IPV6 = re.compile(
        r'^\[[\da-fA-F:]+\](:\d{1,5})?([/?#]|$)')

    # localhost (with optional :port / path)
    RE_LOCALHOST = re.compile(
        r'^localhost(:\d{1,5})?([/?#]|$)', re.IGNORECASE)

    # domain.tld:port — requires at least one dot
    RE_HOST_PORT = re.compile(
        r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*\.)+[a-zA-Z0-9\-]+:\d{1,5}([/?#]|$)')

    # Bare domain: word.word.tld (TLD checked separately against COMMON_TLDS)
    RE_BARE_DOMAIN = re.compile(
        r'^([a-zA-Z0-9\-]+\.)+([a-zA-Z]{2,})([/?#].*)?$')

    # @ with host-like right-hand side (SSRF @ bypass: user@evil.com/path)
    RE_AT_HOST = re.compile(
        r'@([a-zA-Z0-9]([a-zA-Z0-9\-]*\.)*[a-zA-Z0-9\-]+)'
        r'(:\d{1,5})?([/?#]|$)')

    COMMON_TLDS = set([
        # Generic
        'com', 'net', 'org', 'edu', 'gov', 'mil', 'int',
        # Popular new gTLDs
        'io', 'co', 'me', 'tv', 'cc', 'biz', 'info', 'pro',
        'xyz', 'top', 'site', 'online', 'store', 'tech', 'space',
        'fun', 'club', 'vip', 'work', 'live', 'cloud', 'app', 'dev',
        'ai', 'mobi', 'name', 'asia', 'link', 'click', 'network',
        # Country-code TLDs
        'us', 'uk', 'ca', 'au', 'br', 'in', 'cn', 'ru', 'de', 'fr',
        'jp', 'kr', 'nl', 'se', 'no', 'fi', 'dk', 'pl', 'cz', 'it',
        'es', 'pt', 'at', 'ch', 'be', 'ie', 'nz', 'za', 'mx', 'ar',
        'sg', 'hk', 'tw', 'th', 'vn', 'id', 'my', 'ph', 'il',
        # Internal / private
        'local', 'internal', 'corp', 'lan', 'intranet', 'home',
        'localdomain', 'test', 'example', 'invalid',
        'svc', 'cluster', 'node',
    ])

    # ======================== Setup ========================

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("SSRFinder")

        self._enabled = False
        self._counter = 0
        self._counter_lock = threading.Lock()
        self._log = []
        self._log_lock = threading.Lock()
        self._current_entry = None
        self._scanned = set()
        self._scanned_lock = threading.Lock()
        self._semaphore = threading.Semaphore(10)

        SwingUtilities.invokeAndWait(UIRunner(self))

        callbacks.addSuiteTab(self)
        callbacks.registerHttpListener(self)

        self._log_output("[+] SSRFinder loaded successfully!")

    def _log_output(self, msg):
        self._callbacks.printOutput(msg)

    def _log_error(self, msg):
        self._callbacks.printError(msg)

    # ======================== UI ========================

    def _init_ui(self):
        self._main_panel = JPanel(BorderLayout(0, 5))
        self._main_panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))

        config_panel = self._build_config_panel()

        self._table_model = LogTableModel(self)
        self._log_table = JTable(self._table_model)
        self._log_table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self._log_table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS)
        self._log_table.getSelectionModel().addListSelectionListener(
            LogSelectionListener(self)
        )

        cm = self._log_table.getColumnModel()
        col_widths = [50, 60, 300, 120, 300, 60, 140]
        for i, w in enumerate(col_widths):
            cm.getColumn(i).setPreferredWidth(w)
        cm.getColumn(0).setMaxWidth(60)
        cm.getColumn(1).setMaxWidth(80)
        cm.getColumn(5).setMaxWidth(80)

        log_scroll = JScrollPane(self._log_table)

        self._req_viewer = self._callbacks.createMessageEditor(self, False)
        self._resp_viewer = self._callbacks.createMessageEditor(self, False)

        tabs = JTabbedPane()
        tabs.addTab("Request", self._req_viewer.getComponent())
        tabs.addTab("Response", self._resp_viewer.getComponent())

        bottom_split = JSplitPane(JSplitPane.VERTICAL_SPLIT, log_scroll, tabs)
        bottom_split.setResizeWeight(0.5)

        self._main_panel.add(config_panel, BorderLayout.NORTH)
        self._main_panel.add(bottom_split, BorderLayout.CENTER)

    def _build_config_panel(self):
        panel = JPanel()
        panel.setLayout(BoxLayout(panel, BoxLayout.Y_AXIS))
        panel.setBorder(BorderFactory.createTitledBorder(
            BorderFactory.createEtchedBorder(),
            u" SSRF \u88ab\u52a8\u626b\u63cf\u914d\u7f6e ",
            0, 0, Font("Dialog", Font.BOLD, 13)
        ))

        # --- Row 1: Callback type + Enable ---
        r1 = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        r1.add(JLabel(u"\u56de\u663e\u7c7b\u578b:"))
        self._radio_domain = JRadioButton(u"\u57df\u540d\u6a21\u5f0f", True)
        self._radio_ip = JRadioButton(u"IP \u6a21\u5f0f")
        bg = ButtonGroup()
        bg.add(self._radio_domain)
        bg.add(self._radio_ip)
        r1.add(self._radio_domain)
        r1.add(self._radio_ip)
        r1.add(JLabel("        "))
        self._btn_toggle = JButton(u"  \u542f\u52a8\u626b\u63cf  ",
                                   actionPerformed=self._on_toggle)
        r1.add(self._btn_toggle)
        panel.add(r1)

        # --- Row 2: Callback address ---
        r2 = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        r2.add(JLabel(u"\u56de\u663e\u5730\u5740:    "))
        self._txt_callback = JTextField(40)
        self._txt_callback.setToolTipText(
            u"\u57df\u540d\u6a21\u5f0f: callback.dnslog.cn  |  IP\u6a21\u5f0f: 1.2.3.4:8080"
        )
        r2.add(self._txt_callback)
        r2.add(JLabel(u"(\u57df\u540d: http://{n}.addr  IP: http://addr/{n})"))
        panel.add(r2)

        # --- Row 3: Whitelist ---
        r3 = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        r3.add(JLabel(u"\u626b\u63cf\u767d\u540d\u5355:"))
        self._txt_whitelist = JTextField(40)
        self._txt_whitelist.setToolTipText(
            u"\u53ea\u626b\u63cf\u8fd9\u4e9b\u57df\u540d\uff0c\u9017\u53f7\u5206\u9694\uff0c\u652f\u6301 * \u901a\u914d\u7b26\uff0c\u7559\u7a7a\u8868\u793a\u626b\u63cf\u6240\u6709"
        )
        r3.add(self._txt_whitelist)
        r3.add(JLabel(u"(\u9017\u53f7\u5206\u9694, \u652f\u6301 * \u901a\u914d\u7b26, \u7559\u7a7a=\u5168\u90e8)"))
        panel.add(r3)

        # --- Row 4: Blacklist ---
        r4 = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        r4.add(JLabel(u"\u626b\u63cf\u9ed1\u540d\u5355:"))
        self._txt_blacklist = JTextField(40)
        self._txt_blacklist.setToolTipText(
            u"\u8df3\u8fc7\u8fd9\u4e9b\u57df\u540d\uff0c\u9017\u53f7\u5206\u9694\uff0c\u652f\u6301 * \u901a\u914d\u7b26"
        )
        r4.add(self._txt_blacklist)
        r4.add(JLabel(u"(\u9017\u53f7\u5206\u9694, \u652f\u6301 * \u901a\u914d\u7b26, \u9ed1\u540d\u5355\u4f18\u5148)"))
        panel.add(r4)

        # --- Row 5: Action buttons + Status ---
        r5 = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        r5.add(JButton(u"\u6e05\u7a7a\u65e5\u5fd7", actionPerformed=self._on_clear_log))
        r5.add(JButton(u"\u6e05\u7a7a\u7f13\u5b58", actionPerformed=self._on_clear_cache))
        r5.add(JLabel("    "))
        self._lbl_status = JLabel(u"\u72b6\u6001: \u5df2\u505c\u6b62  |  \u8bb0\u5f55: 0")
        self._lbl_status.setFont(Font("Dialog", Font.BOLD, 12))
        r5.add(self._lbl_status)
        panel.add(r5)

        return panel

    # ======================== ITab ========================

    def getTabCaption(self):
        return "SSRF Scanner"

    def getUiComponent(self):
        return self._main_panel

    # ======================== IMessageEditorController ========================

    def getHttpService(self):
        return self._current_entry.http_service if self._current_entry else None

    def getRequest(self):
        return self._current_entry.request if self._current_entry else None

    def getResponse(self):
        return self._current_entry.response if self._current_entry else None

    # ======================== UI Events ========================

    def _on_toggle(self, event):
        self._enabled = not self._enabled
        if self._enabled:
            addr = self._txt_callback.getText().strip()
            if not addr:
                self._enabled = False
                JOptionPane.showMessageDialog(
                    self._main_panel,
                    u"\u8bf7\u5148\u8bbe\u7f6e\u56de\u663e\u5730\u5740\uff01",
                    u"\u9519\u8bef", JOptionPane.ERROR_MESSAGE
                )
                return
            self._btn_toggle.setText(u"  \u505c\u6b62\u626b\u63cf  ")
            self._btn_toggle.setForeground(Color(200, 50, 50))
            self._log_output("[*] Scanner started, callback: %s" % addr)
        else:
            self._btn_toggle.setText(u"  \u542f\u52a8\u626b\u63cf  ")
            self._btn_toggle.setForeground(Color.BLACK)
            self._log_output("[*] Scanner stopped")
        self._refresh_status()

    def _on_clear_log(self, event):
        with self._log_lock:
            self._log = []
            self._counter = 0
        self._current_entry = None
        self._table_model.fireTableDataChanged()
        self._req_viewer.setMessage(bytearray(), True)
        self._resp_viewer.setMessage(bytearray(), False)
        self._refresh_status()

    def _on_clear_cache(self, event):
        with self._scanned_lock:
            self._scanned.clear()
        self._log_output("[*] Scan cache cleared")

    def _refresh_status(self):
        status = u"\u8fd0\u884c\u4e2d" if self._enabled else u"\u5df2\u505c\u6b62"
        with self._log_lock:
            total = len(self._log)
        self._lbl_status.setText(u"\u72b6\u6001: %s  |  \u8bb0\u5f55: %d" % (status, total))

    # ======================== IHttpListener ========================

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if not self._enabled or not messageIsRequest:
            return
        if toolFlag != self._callbacks.TOOL_PROXY:
            return

        try:
            request_info = self._helpers.analyzeRequest(messageInfo)
            url = request_info.getUrl()
            host = url.getHost()
            path = url.getPath()

            if not self._in_scope(host):
                return

            # --- Scan URL / Form parameters ---
            for param in request_info.getParameters():
                if param.getType() == IParameter.PARAM_COOKIE:
                    continue

                if not self._is_ssrf_param(param):
                    continue

                dedup_key = (host, path, param.getName().lower(), str(param.getType()))
                with self._scanned_lock:
                    if dedup_key in self._scanned:
                        continue
                    self._scanned.add(dedup_key)

                t = threading.Thread(
                    target=self._test_standard_param,
                    args=(messageInfo, request_info, param)
                )
                t.daemon = True
                t.start()

            # --- Scan JSON body parameters ---
            self._dispatch_json_scan(messageInfo, request_info, host, path)

        except Exception as e:
            self._log_error("processHttpMessage: %s" % str(e))

    # ======================== Scope Check ========================

    @staticmethod
    def _wildcard_match(pattern, text):
        """Match *text* against a wildcard *pattern* (only ``*`` is special).

        Examples:
            *.example.com   matches  sub.example.com, a.b.example.com
            example.com     matches  example.com  (exact)
            *example*       matches  myexample-site
            *.*.com         matches  a.b.com
        """
        # Fast-path: no wildcard at all → exact match
        if '*' not in pattern:
            return pattern == text

        parts = pattern.split('*')
        # The text must start with parts[0] and end with parts[-1]
        if not text.startswith(parts[0]):
            return False
        if not text.endswith(parts[-1]):
            return False

        # Walk through all parts in order; each must appear sequentially
        pos = 0
        for part in parts:
            if part == '':
                continue
            idx = text.find(part, pos)
            if idx < 0:
                return False
            pos = idx + len(part)
        return True

    def _in_scope(self, host):
        host_lower = host.lower()

        blacklist_text = self._txt_blacklist.getText().strip()
        if blacklist_text:
            for pattern in blacklist_text.split(','):
                pattern = pattern.strip().lower()
                if not pattern:
                    continue
                if self._wildcard_match(pattern, host_lower):
                    return False

        whitelist_text = self._txt_whitelist.getText().strip()
        if whitelist_text:
            for pattern in whitelist_text.split(','):
                pattern = pattern.strip().lower()
                if not pattern:
                    continue
                if self._wildcard_match(pattern, host_lower):
                    return True
            return False

        return True

    # ======================== Value-Based SSRF Detection ========================

    def _looks_like_ssrf_value(self, value):
        """
        Return True when *value* resembles a URL, hostname, or IP that a
        server-side HTTP client might dereference — i.e. an SSRF sink.

        Detection covers:
          scheme://…  //host/…  \\\\host\\…  IPv4  [IPv6]  localhost
          host:port  bare domain (TLD-checked)  user@host (non-email)

        Plain e-mail addresses are explicitly excluded.
        """
        if not value or len(value) < 3:
            return False

        val = value.strip()
        if not val:
            return False

        # ---- Exclude plain e-mail addresses ----
        if self.RE_EMAIL.match(val):
            return False

        # ---- Absolute URL with any scheme ----
        if self.RE_SCHEME_URL.match(val):
            return True

        # ---- Protocol-relative: //host/… ----
        if self.RE_PROTO_RELATIVE.match(val):
            return True

        # ---- UNC path: \\host\share ----
        if self.RE_UNC_PATH.match(val):
            return True

        # ---- IPv4 (optional :port / /path) ----
        if self.RE_IPV4.match(val):
            return True

        # ---- Bracketed IPv6 ----
        if self.RE_IPV6.match(val):
            return True

        # ---- localhost ----
        if self.RE_LOCALHOST.match(val):
            return True

        # ---- domain:port ----
        if self.RE_HOST_PORT.match(val):
            return True

        # ---- Bare domain with known TLD ----
        m = self.RE_BARE_DOMAIN.match(val)
        if m:
            tld = m.group(2).lower()
            if tld in self.COMMON_TLDS:
                return True

        # ---- @ with host target (non-email already excluded above) ----
        if '@' in val:
            m = self.RE_AT_HOST.search(val)
            if m:
                host_part = m.group(1)
                if '.' in host_part:
                    tld = host_part.rsplit('.', 1)[-1].lower()
                    if tld in self.COMMON_TLDS:
                        return True
                after_at = val.split('@', 1)[1]
                if self.RE_IPV4.match(after_at) or after_at.startswith('['):
                    return True

        return False

    # ======================== Parameter Detection ========================

    def _is_ssrf_param(self, param):
        name_lower = param.getName().lower()
        if name_lower in self.SSRF_PARAM_NAMES:
            return True
        try:
            decoded_val = self._helpers.urlDecode(param.getValue())
            if self._looks_like_ssrf_value(decoded_val):
                return True
        except:
            pass
        return False

    # ======================== Counter & Callback URL ========================

    def _next_counter(self):
        with self._counter_lock:
            self._counter += 1
            return self._counter

    _RE_SCHEME_PREFIX = re.compile(
        r'^([a-zA-Z][a-zA-Z0-9+.\-]*://)', re.IGNORECASE)

    @classmethod
    def _detect_value_prefix(cls, value):
        """Return the scheme/protocol prefix that the original value uses.

        Returns one of:
            'http://'   'https://'   'ftp://'  …   (any scheme)
            '//'                                    (protocol-relative)
            '\\\\\\\\'  (escaped repr of \\\\)      (UNC path)
            ''                                      (bare host / IP)
        """
        if not value:
            return ''
        val = value.strip()
        m = cls._RE_SCHEME_PREFIX.match(val)
        if m:
            return m.group(1)
        if val.startswith('//'):
            return '//'
        if val.startswith('\\\\'):
            return '\\\\'
        return ''

    def _build_callback_url(self, counter, prefix=''):
        """Build callback URL preserving the same format as the original value.

        *prefix* comes from ``_detect_value_prefix`` and controls whether
        the payload carries a scheme, is protocol-relative, UNC, or bare.
        """
        addr = self._txt_callback.getText().strip()

        if self._radio_domain.isSelected():
            host = "%d.%s" % (counter, addr)
            if prefix == '\\\\':
                return "\\\\%s\\" % host
            elif prefix:
                return "%s%s/" % (prefix, host)
            else:
                return host
        else:
            clean = re.sub(r'^https?://', '', addr).rstrip('/')
            if prefix == '\\\\':
                return "\\\\%s\\%d" % (clean, counter)
            elif prefix:
                return "%s%s/%d" % (prefix, clean, counter)
            else:
                return "%s/%d" % (clean, counter)

    # ======================== Standard Param Testing ========================

    def _test_standard_param(self, messageInfo, request_info, param):
        self._semaphore.acquire()
        try:
            counter = self._next_counter()

            try:
                original_val = self._helpers.urlDecode(param.getValue())
            except:
                original_val = param.getValue()
            prefix = self._detect_value_prefix(original_val)
            callback_url = self._build_callback_url(counter, prefix)

            new_param = self._helpers.buildParameter(
                param.getName(), callback_url, param.getType()
            )
            modified_request = self._helpers.updateParameter(
                messageInfo.getRequest(), new_param
            )

            http_service = messageInfo.getHttpService()
            resp_obj = self._callbacks.makeHttpRequest(http_service, modified_request)

            resp_bytes = resp_obj.getResponse()
            status_code = "N/A"
            if resp_bytes:
                status_code = str(
                    self._helpers.analyzeResponse(resp_bytes).getStatusCode()
                )

            entry = LogEntry(
                index=counter,
                method=request_info.getMethod(),
                url=str(request_info.getUrl()),
                param_name=param.getName(),
                payload=callback_url,
                status_code=status_code,
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
                request=modified_request,
                response=resp_bytes if resp_bytes else bytearray(),
                http_service=http_service,
            )
            self._append_entry(entry)
        except Exception as e:
            self._log_error("test_standard_param: %s" % str(e))
        finally:
            self._semaphore.release()

    # ======================== JSON Body Scanning ========================

    def _dispatch_json_scan(self, messageInfo, request_info, host, path):
        content_type = ""
        for header in request_info.getHeaders():
            if header.lower().startswith("content-type:"):
                content_type = header.lower()
                break

        if "application/json" not in content_type:
            return

        body_offset = request_info.getBodyOffset()
        body_bytes = messageInfo.getRequest()[body_offset:]
        body_str = self._helpers.bytesToString(body_bytes)

        try:
            json_obj = json.loads(body_str)
        except:
            return

        found_params = self._find_json_ssrf_params(json_obj)
        for param_path, _ in found_params:
            dedup_key = (host, path, param_path, "json")
            with self._scanned_lock:
                if dedup_key in self._scanned:
                    continue
                self._scanned.add(dedup_key)

            t = threading.Thread(
                target=self._test_json_param,
                args=(messageInfo, request_info, json_obj, param_path)
            )
            t.daemon = True
            t.start()

    def _find_json_ssrf_params(self, obj, path=""):
        results = []
        if isinstance(obj, dict):
            for key in obj:
                new_path = "%s.%s" % (path, key) if path else key
                val = obj[key]
                if isinstance(val, basestring):
                    if (key.lower() in self.SSRF_PARAM_NAMES
                            or self._looks_like_ssrf_value(val)):
                        results.append((new_path, key))
                elif isinstance(val, (dict, list)):
                    results.extend(self._find_json_ssrf_params(val, new_path))
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                new_path = "%s[%d]" % (path, i)
                results.extend(self._find_json_ssrf_params(item, new_path))
        return results

    def _get_nested_value(self, obj, path):
        """Get a value from a nested dict/list structure by dot/bracket path."""
        tokens = self._tokenize_json_path(path)
        target = obj
        for tok in tokens:
            target = target[tok]
        return target

    def _set_nested_value(self, obj, path, value):
        """Set a value in a nested dict/list structure by dot/bracket path."""
        tokens = self._tokenize_json_path(path)
        target = obj
        for tok in tokens[:-1]:
            target = target[tok]
        target[tokens[-1]] = value

    @staticmethod
    def _tokenize_json_path(path):
        tokens = []
        buf = ""
        i = 0
        while i < len(path):
            ch = path[i]
            if ch == '.':
                if buf:
                    tokens.append(buf)
                    buf = ""
            elif ch == '[':
                if buf:
                    tokens.append(buf)
                    buf = ""
                j = path.index(']', i)
                tokens.append(int(path[i + 1:j]))
                i = j
            else:
                buf += ch
            i += 1
        if buf:
            tokens.append(buf)
        return tokens

    def _test_json_param(self, messageInfo, request_info, json_obj, param_path):
        self._semaphore.acquire()
        try:
            counter = self._next_counter()

            try:
                original_val = self._get_nested_value(json_obj, param_path)
                prefix = self._detect_value_prefix(original_val) if isinstance(original_val, basestring) else ''
            except:
                prefix = ''
            callback_url = self._build_callback_url(counter, prefix)

            modified_json = copy.deepcopy(json_obj)
            self._set_nested_value(modified_json, param_path, callback_url)

            new_body_str = json.dumps(modified_json)
            new_request = self._helpers.buildHttpMessage(
                list(request_info.getHeaders()),
                self._helpers.stringToBytes(new_body_str),
            )

            http_service = messageInfo.getHttpService()
            resp_obj = self._callbacks.makeHttpRequest(http_service, new_request)

            resp_bytes = resp_obj.getResponse()
            status_code = "N/A"
            if resp_bytes:
                status_code = str(
                    self._helpers.analyzeResponse(resp_bytes).getStatusCode()
                )

            entry = LogEntry(
                index=counter,
                method=request_info.getMethod(),
                url=str(request_info.getUrl()),
                param_name="JSON:" + param_path,
                payload=callback_url,
                status_code=status_code,
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
                request=new_request,
                response=resp_bytes if resp_bytes else bytearray(),
                http_service=http_service,
            )
            self._append_entry(entry)
        except Exception as e:
            self._log_error("test_json_param: %s" % str(e))
        finally:
            self._semaphore.release()

    # ======================== Log Management ========================

    def _append_entry(self, entry):
        with self._log_lock:
            self._log.append(entry)
        SwingUtilities.invokeLater(TableRefresher(self))


# ======================== Data Model ========================


class LogEntry:
    __slots__ = [
        'index', 'method', 'url', 'param_name', 'payload',
        'status_code', 'timestamp', 'request', 'response', 'http_service',
    ]

    def __init__(self, **kwargs):
        for k in self.__slots__:
            setattr(self, k, kwargs.get(k))


# ======================== Swing Table Model ========================


class LogTableModel(AbstractTableModel):
    COLUMNS = ["#", "Method", "URL", "Param", "Payload", "Status", "Time"]

    def __init__(self, extender):
        self._ext = extender

    def getRowCount(self):
        with self._ext._log_lock:
            return len(self._ext._log)

    def getColumnCount(self):
        return len(self.COLUMNS)

    def getColumnName(self, col):
        return self.COLUMNS[col]

    def getValueAt(self, row, col):
        with self._ext._log_lock:
            if row >= len(self._ext._log):
                return ""
            e = self._ext._log[row]
        fields = [
            e.index, e.method, e.url, e.param_name,
            e.payload, e.status_code, e.timestamp,
        ]
        return fields[col] if col < len(fields) else ""


# ======================== Selection Listener ========================


class LogSelectionListener(ListSelectionListener):
    def __init__(self, extender):
        self._ext = extender

    def valueChanged(self, event):
        if event.getValueIsAdjusting():
            return
        row = self._ext._log_table.getSelectedRow()
        if row < 0:
            return
        with self._ext._log_lock:
            if row >= len(self._ext._log):
                return
            entry = self._ext._log[row]
        self._ext._current_entry = entry
        self._ext._req_viewer.setMessage(entry.request, True)
        self._ext._resp_viewer.setMessage(
            entry.response if entry.response else bytearray(), False
        )


# ======================== Swing Runnables ========================


class UIRunner(Runnable):
    def __init__(self, extender):
        self._ext = extender

    def run(self):
        self._ext._init_ui()


class TableRefresher(Runnable):
    def __init__(self, extender):
        self._ext = extender

    def run(self):
        self._ext._table_model.fireTableDataChanged()
        self._ext._refresh_status()
