(() => {
  const navToggle = document.getElementById("navToggle");
  const navMenu = document.getElementById("navMenu");

  if (navToggle && navMenu) {
    navToggle.addEventListener("click", () => {
      const isOpen = navMenu.classList.toggle("is-open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });

    navMenu.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        navMenu.classList.remove("is-open");
        navToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  // Highlight active section link on homepage scroll
  const sections = document.querySelectorAll("section[id]");
  const navLinks = document.querySelectorAll(".nav-link");
  if (sections.length > 0 && "IntersectionObserver" in window) {
    const sectionObserver = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          const id = entry.target.getAttribute("id");
          navLinks.forEach((link) => {
            const href = link.getAttribute("href") || "";
            if (href.endsWith(`#${id}`)) {
              link.classList.add("is-active");
            } else if (href.includes("#")) {
              link.classList.remove("is-active");
            }
          });
        });
      },
      { rootMargin: "-35% 0px -55% 0px" }
    );
    sections.forEach((section) => sectionObserver.observe(section));
  }

  // Reveal-on-scroll animation
  const revealEls = document.querySelectorAll(".reveal");
  if (revealEls.length > 0 && "IntersectionObserver" in window) {
    const revealObserver = new IntersectionObserver(
      (entries, observer) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 }
    );
    revealEls.forEach((el) => revealObserver.observe(el));
  } else {
    revealEls.forEach((el) => el.classList.add("is-visible"));
  }

  // Interactive Telemetry Console on Homepage
  const consoleTabs = document.querySelectorAll(".console-tab");
  const consoleCommandText = document.getElementById("consoleCommandText");
  const consoleStream = document.getElementById("consoleStream");

  const domainPayloads = {
    tls: {
      command: "ecdat discover --target prod-mesh --profile nist-sp800-57",
      lines: [
        { text: "[TLS] api-gateway.ecdat.local:443 -> TLS 1.3 / AES-256-GCM", status: "PASS", type: "ok" },
        { text: "[TLS] legacy-billing.internal:8443 -> TLS 1.1 / RSA-1024", status: "CRITICAL", type: "warn" },
      ],
    },
    code: {
      command: "ecdat scan-repo --path ./services --detect-primitives",
      lines: [
        { text: "[CODE] auth-service/token_signer.py -> Ed25519 + SHA-256", status: "MEDIUM", type: "" },
        { text: "[CODE] payments/legacy_hash.py -> hashlib.md5() detected", status: "CRITICAL", type: "warn" },
      ],
    },
    pqc: {
      command: "ecdat pqc-audit --standards ml-kem,ml-dsa --inventory all",
      lines: [
        { text: "[PQC] vault-kms/root-archive-key -> ML-KEM-768 hybrid active", status: "PQC READY", type: "ok" },
        { text: "[PQC] 14 asymmetric endpoints require Shor migration plan", status: "ACTION", type: "" },
      ],
    },
  };

  function renderDomain(domainKey) {
    if (!consoleCommandText || !consoleStream) return;
    const data = domainPayloads[domainKey];
    if (!data) return;

    consoleCommandText.textContent = data.command;
    consoleStream.replaceChildren();

    data.lines.forEach((item) => {
      const row = document.createElement("div");
      row.className = `stream-line ${item.type}`.trim();

      const label = document.createElement("span");
      label.textContent = item.text;

      const badge = document.createElement("strong");
      badge.textContent = item.status;

      row.append(label, badge);
      consoleStream.appendChild(row);
    });
  }

  if (consoleTabs.length > 0) {
    renderDomain("tls");
    consoleTabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        consoleTabs.forEach((t) => {
          t.classList.remove("is-active");
          t.setAttribute("aria-selected", "false");
        });
        tab.classList.add("is-active");
        tab.setAttribute("aria-selected", "true");
        renderDomain(tab.dataset.domain);
      });
    });
  }

  // Interactive Cryptographic Analyzer (/scanner)
  const cryptoInput = document.getElementById("cryptoInput");
  const runAnalysisBtn = document.getElementById("runAnalysisBtn");
  const loadLegacySample = document.getElementById("loadLegacySample");
  const loadModernSample = document.getElementById("loadModernSample");
  const postureScoreEl = document.getElementById("postureScore");
  const severitySummaryEl = document.getElementById("severitySummary");
  const findingsContainer = document.getElementById("findingsContainer");
  const scannerStatus = document.getElementById("scannerStatus");

  const SAMPLES = {
    legacy: [
      "ssl_protocols TLSv1.1 TLSv1.2;",
      "ssl_ciphers TLS_RSA_WITH_3DES_EDE_CBC_SHA:RC4-MD5;",
      "cert_key_type RSA-1024;",
      "legacy_hash SHA-1;",
      "session_token Ed25519 SHA-256;",
    ].join("\n"),
    modern: [
      "ssl_protocols TLSv1.3;",
      "ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;",
      "kms_key_exchange ML-KEM-768;",
      "code_signing ML-DSA SHA-384;",
    ].join("\n"),
  };

  if (loadLegacySample && cryptoInput) {
    loadLegacySample.addEventListener("click", () => {
      cryptoInput.value = SAMPLES.legacy;
    });
  }

  if (loadModernSample && cryptoInput) {
    loadModernSample.addEventListener("click", () => {
      cryptoInput.value = SAMPLES.modern;
    });
  }

  async function runAnalysis() {
    if (!cryptoInput || !runAnalysisBtn || !findingsContainer) return;
    const content = cryptoInput.value.trim();
    if (!content) {
      scannerStatus.textContent = "Please enter cryptographic text or load a sample first.";
      return;
    }

    runAnalysisBtn.disabled = true;
    scannerStatus.textContent = "Analyzing cryptographic primitives...";

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content }),
      });

      const data = await response.json();
      if (!response.ok) {
        scannerStatus.textContent = data.error || "Analysis failed.";
        return;
      }

      postureScoreEl.textContent = `${data.posture_score}/100`;
      const counts = data.severity_counts || {};
      severitySummaryEl.replaceChildren();
      [
        ["Critical", counts.Critical || 0, "sev-critical"],
        ["High", counts.High || 0, "sev-high"],
        ["Medium", counts.Medium || 0, "sev-medium"],
        ["Pass", counts.Pass || 0, "sev-pass"],
      ].forEach(([label, count, cls]) => {
        const pill = document.createElement("span");
        pill.className = `sev-pill ${cls}`;
        pill.textContent = `${label}: `;
        const strong = document.createElement("strong");
        strong.textContent = String(count);
        pill.appendChild(strong);
        severitySummaryEl.appendChild(pill);
      });

      findingsContainer.replaceChildren();
      if (!data.findings || data.findings.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = "No known cryptographic primitives matched. Try adding TLS, cipher, hash, or key algorithm names (e.g., TLS 1.1, RSA-1024, AES-256-GCM, ML-KEM).";
        findingsContainer.appendChild(empty);
      } else {
        data.findings.forEach((item) => {
          const card = document.createElement("div");
          card.className = "finding-item";

          const top = document.createElement("div");
          top.className = "finding-top";

          const alg = document.createElement("span");
          alg.className = "finding-alg";
          alg.textContent = `${item.asset} • ${item.algorithm}`;

          const badge = document.createElement("span");
          badge.className = `risk-badge risk-${String(item.severity).toLowerCase()}`;
          badge.textContent = item.severity;

          top.append(alg, badge);

          const meta = document.createElement("div");
          meta.className = "finding-meta";
          meta.textContent = `Quantum Status: ${item.quantum_status}`;

          const rec = document.createElement("p");
          rec.className = "finding-rec";
          rec.textContent = item.recommendation;

          card.append(top, meta, rec);
          findingsContainer.appendChild(card);
        });
      }

      scannerStatus.textContent = `Completed: ${data.total_findings} primitive(s) classified.`;
    } catch (_err) {
      scannerStatus.textContent = "Network error while contacting Flask /api/analyze.";
    } finally {
      runAnalysisBtn.disabled = false;
    }
  }

  if (runAnalysisBtn) {
    runAnalysisBtn.addEventListener("click", runAnalysis);
  }

  // Source Code Cryptographic Scanner (/code-scanner)
  const codeScanForm = document.getElementById("codeScanForm");
  const sourceFileInput = document.getElementById("sourceFileInput");
  const uploadDropzone = document.getElementById("uploadDropzone");
  const selectedFilesList = document.getElementById("selectedFilesList");
  const codeScannerStatus = document.getElementById("codeScannerStatus");
  const clearFilesBtn = document.getElementById("clearFilesBtn");
  const scanFilesBtn = document.getElementById("scanFilesBtn");
  const fileSummaryStrip = document.getElementById("fileSummaryStrip");
  const fileSummaryItems = document.getElementById("fileSummaryItems");
  const codePostureScore = document.getElementById("codePostureScore");
  const codeSeveritySummary = document.getElementById("codeSeveritySummary");
  const codeFindingsContainer = document.getElementById("codeFindingsContainer");
  const codeSeverityFilter = document.getElementById("codeSeverityFilter");
  const exportScanJsonBtn = document.getElementById("exportScanJsonBtn");
  const exportCbomBtn = document.getElementById("exportCbomBtn");
  const downloadPdfBtn = document.getElementById("downloadPdfBtn");

  if (codeScanForm && sourceFileInput) {
    let selectedFiles = [];
    let lastScanPayload = null;
    let activeSeverityFilter = "all";

    const ALLOWED_EXTS = [".py", ".java", ".js", ".txt"];

    function formatBytes(bytes) {
      if (bytes < 1024) return `${bytes} B`;
      if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
      return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }

    function hasAllowedExtension(name) {
      const lower = name.toLowerCase();
      return ALLOWED_EXTS.some((ext) => lower.endsWith(ext));
    }

    function updateSelectedFilesUI() {
      selectedFilesList.replaceChildren();
      if (selectedFiles.length === 0) {
        codeScannerStatus.textContent = "No files selected yet.";
        clearFilesBtn.hidden = true;
        return;
      }

      clearFilesBtn.hidden = false;
      selectedFiles.forEach((file) => {
        const row = document.createElement("div");
        row.className = "selected-file-row";

        const nameEl = document.createElement("span");
        nameEl.className = "selected-file-name";
        nameEl.textContent = file.name;

        const metaEl = document.createElement("span");
        metaEl.className = "selected-file-meta";
        metaEl.textContent = formatBytes(file.size);

        row.append(nameEl, metaEl);
        selectedFilesList.appendChild(row);
      });

      codeScannerStatus.textContent = `${selectedFiles.length} file(s) ready to scan via /api/scan-code.`;
    }

    function setFiles(fileList) {
      const incoming = Array.from(fileList || []);
      const valid = [];
      const rejected = [];

      incoming.forEach((file) => {
        if (hasAllowedExtension(file.name)) {
          valid.push(file);
        } else {
          rejected.push(file.name);
        }
      });

      selectedFiles = valid.slice(0, 10);
      updateSelectedFilesUI();

      if (rejected.length > 0) {
        codeScannerStatus.textContent = `Skipped unsupported file(s): ${rejected.join(", ")}. Allowed: .py, .java, .js, .txt.`;
      } else if (incoming.length > 10) {
        codeScannerStatus.textContent = "Selected first 10 files (maximum per scan).";
      }
    }

    sourceFileInput.addEventListener("change", () => {
      setFiles(sourceFileInput.files);
    });

    if (uploadDropzone) {
      ["dragenter", "dragover"].forEach((evt) => {
        uploadDropzone.addEventListener(evt, (e) => {
          e.preventDefault();
          uploadDropzone.classList.add("is-dragover");
        });
      });

      ["dragleave", "drop"].forEach((evt) => {
        uploadDropzone.addEventListener(evt, (e) => {
          e.preventDefault();
          uploadDropzone.classList.remove("is-dragover");
        });
      });

      uploadDropzone.addEventListener("drop", (e) => {
        setFiles(e.dataTransfer.files);
      });
    }

    clearFilesBtn.addEventListener("click", () => {
      selectedFiles = [];
      sourceFileInput.value = "";
      updateSelectedFilesUI();
    });

    function renderFilteredFindings() {
      codeFindingsContainer.replaceChildren();
      if (!lastScanPayload) return;

      const allFindings = lastScanPayload.findings || [];
      const visible =
        activeSeverityFilter === "all"
          ? allFindings
          : allFindings.filter((f) => f.severity === activeSeverityFilter);

      if (allFindings.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent =
          "No cryptographic algorithm references were detected in the uploaded source file(s).";
        codeFindingsContainer.appendChild(empty);
        return;
      }

      if (visible.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = `No findings with severity "${activeSeverityFilter}".`;
        codeFindingsContainer.appendChild(empty);
        return;
      }

      visible.forEach((item) => {
        const card = document.createElement("div");
        card.className = "finding-item";

        const top = document.createElement("div");
        top.className = "finding-top";

        const alg = document.createElement("span");
        alg.className = "finding-alg";
        alg.textContent = item.algorithm;

        const badge = document.createElement("span");
        badge.className = `risk-badge risk-${String(item.severity).toLowerCase()}`;
        badge.textContent = item.severity;

        top.append(alg, badge);

        const location = document.createElement("div");
        location.className = "finding-location";
        location.textContent = `File: ${item.file_name} • Line ${item.line_number}`;

        const meta = document.createElement("div");
        meta.className = "finding-meta";
        meta.textContent = `Classification: ${item.quantum_status}`;

        const snippet = document.createElement("code");
        snippet.className = "finding-snippet";
        snippet.textContent = item.line_snippet;

        const rec = document.createElement("p");
        rec.className = "finding-rec";
        rec.textContent = item.recommendation;

        card.append(top, location, meta, snippet, rec);
        codeFindingsContainer.appendChild(card);
      });
    }

    if (codeSeverityFilter) {
      codeSeverityFilter.querySelectorAll("button[data-filter]").forEach((btn) => {
        btn.addEventListener("click", () => {
          codeSeverityFilter.querySelectorAll("button").forEach((b) => b.classList.remove("is-active"));
          btn.classList.add("is-active");
          activeSeverityFilter = btn.dataset.filter || "all";
          renderFilteredFindings();
        });
      });
    }

    if (exportScanJsonBtn) {
      exportScanJsonBtn.addEventListener("click", () => {
        if (!lastScanPayload) return;
        const blob = new Blob([JSON.stringify(lastScanPayload, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "ecdat-source-scan-report.json";
        a.click();
        URL.revokeObjectURL(url);
      });
    }

    if (exportCbomBtn) {
      exportCbomBtn.addEventListener("click", async () => {
        if (!lastScanPayload) return;
        exportCbomBtn.disabled = true;
        codeScannerStatus.textContent = "Building CycloneDX CBOM...";
        try {
          const response = await fetch("/api/export-cbom", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(lastScanPayload),
          });
          const data = await response.json();
          if (!response.ok) {
            codeScannerStatus.textContent = data.error || "CBOM export failed.";
            return;
          }
          const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "ecdat-cbom.cdx.json";
          a.click();
          URL.revokeObjectURL(url);
          const unsafe = (lastScanPayload.inventory && lastScanPayload.inventory.mosca_unsafe) || 0;
          codeScannerStatus.textContent = `Downloaded CycloneDX CBOM. Mosca flags ${unsafe} asset(s) as urgent.`;
        } catch (_err) {
          codeScannerStatus.textContent = "Network error while exporting the CBOM.";
        } finally {
          exportCbomBtn.disabled = false;
        }
      });
    }

    if (downloadPdfBtn) {
      downloadPdfBtn.addEventListener("click", async () => {
        if (!lastScanPayload) {
          codeScannerStatus.textContent = "Run a source code scan before downloading the PDF report.";
          return;
        }

        const labelSpan = downloadPdfBtn.querySelector("span");
        const originalText = labelSpan ? labelSpan.textContent : "Download PDF Report";
        downloadPdfBtn.disabled = true;
        if (labelSpan) labelSpan.textContent = "Generating PDF...";
        codeScannerStatus.textContent = "Generating PDF security audit report...";

        try {
          const response = await fetch("/api/export-pdf", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(lastScanPayload),
          });

          if (!response.ok) {
            let errMsg = "Failed to generate PDF report.";
            try {
              const errData = await response.json();
              if (errData.error) errMsg = errData.error;
            } catch (_ignore) {
              // Keep default message
            }
            codeScannerStatus.textContent = errMsg;
            return;
          }

          const pdfBlob = await response.blob();
          const disposition = response.headers.get("Content-Disposition") || "";
          const match = disposition.match(/filename="?([^"]+)"?/i);
          const filename = match ? match[1] : "ecdat-security-audit-report.pdf";

          const url = URL.createObjectURL(pdfBlob);
          const a = document.createElement("a");
          a.href = url;
          a.download = filename;
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);

          codeScannerStatus.textContent = `Downloaded PDF report (${filename}).`;
        } catch (_err) {
          codeScannerStatus.textContent = "Network error while generating PDF report.";
        } finally {
          downloadPdfBtn.disabled = !lastScanPayload;
          if (labelSpan) labelSpan.textContent = originalText;
        }
      });
    }

    codeScanForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (selectedFiles.length === 0) {
        codeScannerStatus.textContent = "Please upload at least one .py, .java, .js, or .txt file.";
        return;
      }

      const formData = new FormData();
      selectedFiles.forEach((file) => formData.append("files", file));

      scanFilesBtn.disabled = true;
      codeScannerStatus.textContent = `Scanning ${selectedFiles.length} file(s)...`;

      try {
        const response = await fetch("/api/scan-code", {
          method: "POST",
          body: formData,
        });
        const data = await response.json();

        if (!response.ok) {
          codeScannerStatus.textContent = data.error || "Source code scan failed.";
          return;
        }

        lastScanPayload = data;
        try {
          sessionStorage.setItem("ecdat_last_code_scan", JSON.stringify(data));
        } catch (_ignore) {
          // Ignore storage quota / privacy mode errors
        }
        codePostureScore.textContent = `${data.posture_score}/100`;

        const counts = data.severity_counts || {};
        codeSeveritySummary.replaceChildren();
        [
          ["Critical", counts.Critical || 0, "sev-critical"],
          ["High", counts.High || 0, "sev-high"],
          ["Medium", counts.Medium || 0, "sev-medium"],
          ["Low", counts.Low || 0, "sev-low"],
          ["Pass", counts.Pass || 0, "sev-pass"],
        ].forEach(([label, count, cls]) => {
          const pill = document.createElement("span");
          pill.className = `sev-pill ${cls}`;
          pill.textContent = `${label}: `;
          const strong = document.createElement("strong");
          strong.textContent = String(count);
          pill.appendChild(strong);
          codeSeveritySummary.appendChild(pill);
        });

        fileSummaryItems.replaceChildren();
        (data.file_summaries || []).forEach((summary) => {
          const row = document.createElement("div");
          row.className = "file-summary-row";

          const left = document.createElement("span");
          left.className = "mono truncate";
          left.textContent = `${summary.file_name} (${summary.line_count} lines)`;

          const right = document.createElement("span");
          right.className = "mono muted";
          right.textContent = `${summary.findings_count} finding(s)`;

          row.append(left, right);
          fileSummaryItems.appendChild(row);
        });
        fileSummaryStrip.hidden = (data.file_summaries || []).length === 0;
        exportScanJsonBtn.hidden = false;
        if (exportCbomBtn) exportCbomBtn.hidden = false;
        if (downloadPdfBtn) {
          downloadPdfBtn.disabled = false;
          downloadPdfBtn.title = "Download PDF Security Audit Report";
        }

        activeSeverityFilter = "all";
        if (codeSeverityFilter) {
          codeSeverityFilter.querySelectorAll("button").forEach((b) => {
            b.classList.toggle("is-active", b.dataset.filter === "all");
          });
        }

        renderFilteredFindings();
        codeScannerStatus.textContent = `Scanned ${data.files_scanned} file(s): ${data.total_findings} cryptographic finding(s).`;
      } catch (_err) {
        codeScannerStatus.textContent = "Network error while contacting Flask /api/scan-code.";
      } finally {
        scanFilesBtn.disabled = false;
      }
    });
  }

  // Quantum Vulnerability Analysis Dashboard (/quantum-dashboard)
  const quantumEmptyState = document.getElementById("quantumEmptyState");
  const quantumDashboardContent = document.getElementById("quantumDashboardContent");
  const quantumQuickUploadForm = document.getElementById("quantumQuickUploadForm");
  const quantumFileInput = document.getElementById("quantumFileInput");
  const quantumUploadSubmitBtn = document.getElementById("quantumUploadSubmitBtn");
  const quantumDashboardStatus = document.getElementById("quantumDashboardStatus");
  const quantumReuploadTrigger = document.getElementById("quantumReuploadTrigger");
  const downloadQuantumPdfBtn = document.getElementById("downloadQuantumPdfBtn");

  if (quantumEmptyState && quantumDashboardContent) {
    let activeScanPayload = null;
    let activeQuantumData = null;

    function getCachedScan() {
      try {
        const raw = sessionStorage.getItem("ecdat_last_code_scan");
        return raw ? JSON.parse(raw) : null;
      } catch (_ignore) {
        return null;
      }
    }

    function saveCachedScan(payload) {
      try {
        sessionStorage.setItem("ecdat_last_code_scan", JSON.stringify(payload));
      } catch (_ignore) {
        // Ignore storage errors
      }
    }

    function renderDonutChart(distribution, totalCount) {
      const wrap = document.getElementById("quantumDonutChart");
      const legend = document.getElementById("quantumDonutLegend");
      if (!wrap || !legend) return;

      const segments = [
        { key: "Vulnerable", label: "Quantum-Vulnerable", color: "#f59e0b", count: distribution.Vulnerable || 0 },
        { key: "Secure", label: "Secure / PQC-Ready", color: "#10b981", count: distribution.Secure || 0 },
        { key: "Deprecated", label: "Deprecated / Broken", color: "#f43f5e", count: distribution.Deprecated || 0 },
        { key: "Review", label: "Requires Review", color: "#22d3ee", count: distribution.Review || 0 },
      ];

      const svgNS = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(svgNS, "svg");
      svg.setAttribute("viewBox", "0 0 180 180");
      svg.setAttribute("width", "190");
      svg.setAttribute("height", "190");

      const radius = 64;
      const circumference = 2 * Math.PI * radius;

      const bgCircle = document.createElementNS(svgNS, "circle");
      bgCircle.setAttribute("cx", "90");
      bgCircle.setAttribute("cy", "90");
      bgCircle.setAttribute("r", String(radius));
      bgCircle.setAttribute("fill", "none");
      bgCircle.setAttribute("stroke", "rgba(148, 163, 184, 0.16)");
      bgCircle.setAttribute("stroke-width", "20");
      svg.appendChild(bgCircle);

      let offset = 0;
      if (totalCount > 0) {
        segments.forEach((seg) => {
          if (seg.count <= 0) return;
          const segLen = (seg.count / totalCount) * circumference;
          const circle = document.createElementNS(svgNS, "circle");
          circle.setAttribute("cx", "90");
          circle.setAttribute("cy", "90");
          circle.setAttribute("r", String(radius));
          circle.setAttribute("fill", "none");
          circle.setAttribute("stroke", seg.color);
          circle.setAttribute("stroke-width", "20");
          circle.setAttribute("stroke-dasharray", `${segLen} ${circumference - segLen}`);
          circle.setAttribute("stroke-dashoffset", String(-offset));
          circle.setAttribute("transform", "rotate(-90 90 90)");
          svg.appendChild(circle);
          offset += segLen;
        });
      }

      const centerNum = document.createElementNS(svgNS, "text");
      centerNum.setAttribute("x", "90");
      centerNum.setAttribute("y", "88");
      centerNum.setAttribute("text-anchor", "middle");
      centerNum.setAttribute("fill", "#f1f5f9");
      centerNum.setAttribute("font-size", "24");
      centerNum.setAttribute("font-weight", "800");
      centerNum.setAttribute("font-family", "JetBrains Mono, monospace");
      centerNum.textContent = String(totalCount);

      const centerLabel = document.createElementNS(svgNS, "text");
      centerLabel.setAttribute("x", "90");
      centerLabel.setAttribute("y", "108");
      centerLabel.setAttribute("text-anchor", "middle");
      centerLabel.setAttribute("fill", "#94a3b8");
      centerLabel.setAttribute("font-size", "11");
      centerLabel.textContent = "Findings";

      svg.append(centerNum, centerLabel);
      wrap.replaceChildren(svg);

      legend.replaceChildren();
      segments.forEach((seg) => {
        const pct = totalCount > 0 ? `${((seg.count / totalCount) * 100).toFixed(0)}%` : "0%";
        const row = document.createElement("div");
        row.className = "legend-item";

        const left = document.createElement("span");
        left.className = "legend-left";

        const swatch = document.createElement("span");
        swatch.className = "legend-swatch";
        swatch.style.backgroundColor = seg.color;

        const name = document.createElement("span");
        name.textContent = seg.label;

        left.append(swatch, name);

        const right = document.createElement("strong");
        right.className = "mono";
        right.textContent = `${seg.count} (${pct})`;

        row.append(left, right);
        legend.appendChild(row);
      });
    }

    function renderOriginBars(originCounts, totalCount) {
      const container = document.getElementById("quantumOriginChart");
      if (!container) return;

      const bars = [
        { label: "Shor's Algorithm (Asymmetric)", count: originCounts["Shor's Algorithm (Asymmetric)"] || 0, color: "#f59e0b" },
        { label: "Conventional Weakness (Broken/Legacy)", count: originCounts["Conventional Weakness"] || 0, color: "#f43f5e" },
        { label: "Grover / Key & Hash Margin Review", count: originCounts["Grover / Margin Review"] || 0, color: "#22d3ee" },
        { label: "Quantum-Resistant / NIST PQC", count: originCounts["Quantum-Resistant / PQC"] || 0, color: "#10b981" },
      ];

      container.replaceChildren();
      bars.forEach((bar) => {
        const pct = totalCount > 0 ? Math.round((bar.count / totalCount) * 100) : 0;

        const item = document.createElement("div");
        const header = document.createElement("div");
        header.className = "bar-item-header";

        const title = document.createElement("span");
        title.textContent = bar.label;

        const value = document.createElement("strong");
        value.className = "mono";
        value.textContent = `${bar.count} (${pct}%)`;

        header.append(title, value);

        const track = document.createElement("div");
        track.className = "bar-track";

        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = `${pct}%`;
        fill.style.backgroundColor = bar.color;

        track.appendChild(fill);
        item.append(header, track);
        container.appendChild(item);
      });
    }

    function renderQuantumDashboard(qData) {
      activeQuantumData = qData;
      quantumEmptyState.hidden = true;
      quantumDashboardContent.hidden = false;
      if (downloadQuantumPdfBtn) {
        downloadQuantumPdfBtn.disabled = false;
      }

      document.getElementById("quantumReadinessLabel").textContent = qData.overall_quantum_readiness || "--";
      document.getElementById("quantumReadinessSummary").textContent = qData.readiness_summary || "";
      document.getElementById("quantumScanMeta").textContent =
        `${qData.files_scanned || 0} file(s) • ${qData.total_lines_scanned || 0} lines scanned`;

      const cat = qData.category_counts || {};
      const totalDetected = qData.total_algorithms_detected || 0;
      document.getElementById("kpiTotalAlgorithms").textContent = String(totalDetected);
      document.getElementById("kpiUniqueAlgorithms").textContent = `${qData.unique_algorithms_count || 0} unique primitive(s)`;
      document.getElementById("kpiQuantumVulnerable").textContent = String(cat["Quantum-Vulnerable"] || 0);
      document.getElementById("kpiPostQuantumReady").textContent = String(cat["Post-Quantum Ready"] || 0);
      document.getElementById("kpiRequiresReview").textContent = String(cat["Requires Review"] || 0);
      document.getElementById("kpiDeprecatedBroken").textContent = String(cat["Deprecated / Broken"] || 0);

      renderDonutChart(qData.chart_distribution || {}, totalDetected);
      renderOriginBars(qData.risk_origin_counts || {}, totalDetected);

      const profiles = qData.algorithm_profiles || [];
      document.getElementById("quantumTableCount").textContent = `${profiles.length} unique algorithm(s)`;

      const tbody = document.getElementById("quantumComparisonBody");
      const expList = document.getElementById("quantumExplanationsList");
      const recList = document.getElementById("quantumRecommendationsList");
      tbody.replaceChildren();
      expList.replaceChildren();
      recList.replaceChildren();

      if (profiles.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "muted";
        td.textContent = "No cryptographic algorithm references were detected in the scanned files.";
        tr.appendChild(td);
        tbody.appendChild(tr);

        const emptyExp = document.createElement("div");
        emptyExp.className = "empty-state";
        emptyExp.textContent = "No cryptographic algorithms detected to explain.";
        expList.appendChild(emptyExp);

        const emptyRec = document.createElement("div");
        emptyRec.className = "empty-state";
        emptyRec.textContent = "No cryptographic remediation actions required for the scanned files.";
        recList.appendChild(emptyRec);
        return;
      }

      profiles.forEach((prof) => {
        const tr = document.createElement("tr");

        const tdAlg = document.createElement("td");
        tdAlg.className = "mono";
        tdAlg.textContent = prof.algorithm;

        const tdLoc = document.createElement("td");
        tdLoc.className = "mono muted";
        const locs = prof.locations || [];
        const previewLocs = locs.slice(0, 4).join(", ") + (locs.length > 4 ? ` (+${locs.length - 4})` : "");
        tdLoc.textContent = `${prof.occurrences}x (${previewLocs})`;

        const tdOrigin = document.createElement("td");
        tdOrigin.textContent = prof.risk_origin;

        const tdStatus = document.createElement("td");
        tdStatus.textContent = prof.quantum_status;

        const tdSev = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = `risk-badge risk-${String(prof.severity).toLowerCase()}`;
        badge.textContent = prof.severity;
        tdSev.appendChild(badge);

        const tdAction = document.createElement("td");
        tdAction.textContent = prof.recommended_action;

        tr.append(tdAlg, tdLoc, tdOrigin, tdStatus, tdSev, tdAction);
        tbody.appendChild(tr);

        // Explanation card
        const expCard = document.createElement("div");
        expCard.className = "finding-item";

        const expTop = document.createElement("div");
        expTop.className = "finding-top";

        const expAlg = document.createElement("span");
        expAlg.className = "finding-alg";
        expAlg.textContent = `${prof.algorithm} • ${prof.category}`;

        const expBadge = document.createElement("span");
        expBadge.className = `risk-badge risk-${String(prof.severity).toLowerCase()}`;
        expBadge.textContent = prof.severity;

        expTop.append(expAlg, expBadge);

        const expMeta = document.createElement("div");
        expMeta.className = "finding-meta";
        expMeta.textContent = `Origin: ${prof.risk_origin} | Status: ${prof.quantum_status}`;

        const expBody = document.createElement("p");
        expBody.className = "finding-rec";
        expBody.textContent = prof.explanation;

        expCard.append(expTop, expMeta, expBody);
        expList.appendChild(expCard);
      });

      (qData.recommendations || []).forEach((recItem) => {
        const recCard = document.createElement("div");
        recCard.className = "finding-item";

        const top = document.createElement("div");
        top.className = "finding-top";

        const title = document.createElement("span");
        title.className = "finding-alg";
        title.textContent = `${recItem.algorithm} (${recItem.category})`;

        const badge = document.createElement("span");
        badge.className = `risk-badge risk-${String(recItem.severity).toLowerCase()}`;
        badge.textContent = recItem.severity;

        top.append(title, badge);

        const actionText = document.createElement("p");
        actionText.className = "finding-rec";
        actionText.textContent = recItem.action;

        recCard.append(top, actionText);
        recList.appendChild(recCard);
      });
    }

    async function loadInitialQuantumAnalysis() {
      try {
        const res = await fetch("/api/quantum-analysis");
        const data = await res.json();
        if (res.ok && data.has_scan_data) {
          activeScanPayload = getCachedScan();
          renderQuantumDashboard(data);
          return;
        }
      } catch (_ignore) {
        // Fall through to cached check
      }

      const cached = getCachedScan();
      if (cached && Array.isArray(cached.file_summaries) && cached.file_summaries.length > 0) {
        try {
          const postRes = await fetch("/api/quantum-analysis", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(cached),
          });
          const postData = await postRes.json();
          if (postRes.ok && postData.has_scan_data) {
            activeScanPayload = cached;
            renderQuantumDashboard(postData);
          }
        } catch (_ignore) {
          // Keep empty state visible
        }
      }
    }

    if (quantumFileInput && quantumUploadSubmitBtn) {
      quantumFileInput.addEventListener("change", () => {
        const count = quantumFileInput.files ? quantumFileInput.files.length : 0;
        quantumUploadSubmitBtn.disabled = count === 0;
        quantumDashboardStatus.textContent =
          count > 0 ? `${count} file(s) selected and ready for scan.` : "Waiting for uploaded source files.";
      });
    }

    if (quantumQuickUploadForm && quantumFileInput) {
      quantumQuickUploadForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const files = Array.from(quantumFileInput.files || []);
        if (files.length === 0) return;

        const formData = new FormData();
        files.forEach((f) => formData.append("files", f));
        quantumUploadSubmitBtn.disabled = true;
        quantumDashboardStatus.textContent = `Scanning ${files.length} file(s)...`;

        try {
          const scanRes = await fetch("/api/scan-code", { method: "POST", body: formData });
          const scanData = await scanRes.json();
          if (!scanRes.ok) {
            quantumDashboardStatus.textContent = scanData.error || "File scan failed.";
            return;
          }

          activeScanPayload = scanData;
          saveCachedScan(scanData);

          const qRes = await fetch("/api/quantum-analysis", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(scanData),
          });
          const qData = await qRes.json();
          if (qRes.ok && qData.has_scan_data) {
            renderQuantumDashboard(qData);
          }
        } catch (_err) {
          quantumDashboardStatus.textContent = "Network error while scanning source files.";
        } finally {
          quantumUploadSubmitBtn.disabled = false;
        }
      });
    }

    if (quantumReuploadTrigger) {
      quantumReuploadTrigger.addEventListener("click", () => {
        quantumEmptyState.hidden = false;
        quantumEmptyState.scrollIntoView({ behavior: "smooth" });
      });
    }

    if (downloadQuantumPdfBtn) {
      downloadQuantumPdfBtn.addEventListener("click", async () => {
        const payloadToSend = activeScanPayload || getCachedScan() || {};
        const labelSpan = downloadQuantumPdfBtn.querySelector("span");
        const originalText = labelSpan ? labelSpan.textContent : "Download Quantum PDF";
        downloadQuantumPdfBtn.disabled = true;
        if (labelSpan) labelSpan.textContent = "Generating PDF...";

        try {
          const res = await fetch("/api/export-quantum-pdf", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payloadToSend),
          });
          if (!res.ok) {
            return;
          }
          const pdfBlob = await res.blob();
          const disposition = res.headers.get("Content-Disposition") || "";
          const match = disposition.match(/filename="?([^"]+)"?/i);
          const filename = match ? match[1] : "ecdat-quantum-security-analysis.pdf";
          const url = URL.createObjectURL(pdfBlob);
          const a = document.createElement("a");
          a.href = url;
          a.download = filename;
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        } finally {
          downloadQuantumPdfBtn.disabled = !activeQuantumData;
          if (labelSpan) labelSpan.textContent = originalText;
        }
      });
    }

    loadInitialQuantumAnalysis();
  }
})();
