/* ==========================================================================
   Cyber Privacy & Password Vault Guide — Vanilla JavaScript
   All password analysis, random generation, and encryption-step reveals run
   entirely inside the browser. Zero network requests, zero tracking.
   ========================================================================== */

(function () {
  "use strict";

  /* ------------------------------------------------------------------------
     Shared Utilities
     ------------------------------------------------------------------------ */
  function bytesToHex(buffer) {
    var bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    var hex = [];
    for (var i = 0; i < bytes.length; i++) {
      hex.push(bytes[i].toString(16).padStart(2, "0"));
    }
    return hex.join("");
  }

  function formatHexGroups(hex, groupSize, maxChars) {
    var sliced = maxChars && hex.length > maxChars ? hex.slice(0, maxChars) : hex;
    var groups = [];
    for (var i = 0; i < sliced.length; i += groupSize) {
      groups.push(sliced.slice(i, i + groupSize));
    }
    return groups.join(" ") + (maxChars && hex.length > maxChars ? " …" : "");
  }

  function getRandomBytes(length) {
    var out = new Uint8Array(length);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(out);
    } else {
      for (var i = 0; i < length; i++) {
        out[i] = Math.floor(Math.random() * 256);
      }
    }
    return out;
  }

  function randomInt(max) {
    if (max <= 0) return 0;
    if (window.crypto && window.crypto.getRandomValues) {
      var limit = Math.floor(0xffffffff / max) * max;
      var buf = new Uint32Array(1);
      do {
        window.crypto.getRandomValues(buf);
      } while (buf[0] >= limit);
      return buf[0] % max;
    }
    return Math.floor(Math.random() * max);
  }

  function utf8Bytes(text) {
    if (window.TextEncoder) {
      return new TextEncoder().encode(text);
    }
    var arr = [];
    for (var i = 0; i < text.length; i++) {
      arr.push(text.charCodeAt(i) & 0xff);
    }
    return new Uint8Array(arr);
  }

  /* Pure-JS deterministic fallback digest used only if Web Crypto subtle is
     unavailable (e.g., restricted file:// origin). */
  function fallbackHashHex(bytes) {
    var h = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    for (var i = 0; i < bytes.length; i++) {
      var idx = i % 8;
      h[idx] = Math.imul(h[idx] ^ (bytes[i] + ((i + 1) * 0x9e3779b1)), 0x01000193) >>> 0;
      h[(idx + 3) % 8] = (h[(idx + 3) % 8] + ((h[idx] << 7) | (h[idx] >>> 25))) >>> 0;
    }
    return h
      .map(function (v) {
        return v.toString(16).padStart(8, "0");
      })
      .join("");
  }

  function sha256Hex(bytes) {
    if (window.crypto && window.crypto.subtle) {
      return window.crypto.subtle.digest("SHA-256", bytes).then(bytesToHex);
    }
    return Promise.resolve(fallbackHashHex(bytes));
  }

  function pbkdf2Hex(secretText, saltBytes, iterations) {
    var secretBytes = utf8Bytes(secretText);
    if (window.crypto && window.crypto.subtle) {
      return window.crypto.subtle
        .importKey("raw", secretBytes, "PBKDF2", false, ["deriveBits", "deriveKey"])
        .then(function (keyMaterial) {
          return window.crypto.subtle.deriveKey(
            {
              name: "PBKDF2",
              salt: saltBytes,
              iterations: iterations,
              hash: "SHA-256"
            },
            keyMaterial,
            { name: "AES-GCM", length: 256 },
            true,
            ["encrypt"]
          );
        })
        .then(function (aesKey) {
          return window.crypto.subtle.exportKey("raw", aesKey).then(function (raw) {
            return { key: aesKey, hex: bytesToHex(raw), real: true };
          });
        })
        .catch(function () {
          var combined = new Uint8Array(secretBytes.length + saltBytes.length);
          combined.set(secretBytes, 0);
          combined.set(saltBytes, secretBytes.length);
          return { key: null, hex: fallbackHashHex(combined), real: false };
        });
    }
    var combinedFallback = new Uint8Array(secretBytes.length + saltBytes.length);
    combinedFallback.set(secretBytes, 0);
    combinedFallback.set(saltBytes, secretBytes.length);
    return Promise.resolve({
      key: null,
      hex: fallbackHashHex(combinedFallback),
      real: false
    });
  }

  function encryptAesGcm(secretText, aesKey, ivBytes, derivedHex) {
    var plain = utf8Bytes(secretText);
    if (aesKey && window.crypto && window.crypto.subtle) {
      return window.crypto.subtle
        .encrypt({ name: "AES-GCM", iv: ivBytes }, aesKey, plain)
        .then(function (cipherBuf) {
          var all = new Uint8Array(cipherBuf);
          var tagStart = Math.max(0, all.length - 16);
          return {
            cipherHex: bytesToHex(all.slice(0, tagStart)),
            tagHex: bytesToHex(all.slice(tagStart)),
            totalBytes: all.length,
            mode: "Web Crypto AES-256-GCM"
          };
        });
    }
    var pseudo = new Uint8Array(plain.length);
    var seedBytes = utf8Bytes(derivedHex + bytesToHex(ivBytes));
    for (var i = 0; i < plain.length; i++) {
      pseudo[i] = plain[i] ^ seedBytes[i % seedBytes.length];
    }
    var tag = fallbackHashHex(new Uint8Array(Array.from(pseudo).concat(Array.from(ivBytes)))).slice(0, 32);
    return Promise.resolve({
      cipherHex: bytesToHex(pseudo),
      tagHex: tag,
      totalBytes: pseudo.length + 16,
      mode: "Local fallback simulation"
    });
  }

  function copyText(text, feedbackEl, defaultMsg) {
    if (!text) return;
    function show(msg) {
      if (!feedbackEl) return;
      feedbackEl.textContent = msg;
      window.setTimeout(function () {
        if (feedbackEl.textContent === msg) {
          feedbackEl.textContent = defaultMsg || "";
        }
      }, 2200);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard
        .writeText(text)
        .then(function () {
          show("Copied to clipboard.");
        })
        .catch(function () {
          legacyCopy(text, show);
        });
    } else {
      legacyCopy(text, show);
    }
  }

  function legacyCopy(text, done) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      done("Copied to clipboard.");
    } catch (e) {
      done("Select the text and copy manually.");
    }
    document.body.removeChild(area);
  }

  /* ------------------------------------------------------------------------
     Mobile Navigation Toggle
     ------------------------------------------------------------------------ */
  function initNavigation() {
    var toggle = document.querySelector("[data-menu-toggle]");
    var mobileNav = document.querySelector("[data-mobile-nav]");
    if (!toggle || !mobileNav) return;

    function setOpen(open) {
      mobileNav.classList.toggle("is-open", open);
      toggle.setAttribute("aria-expanded", String(open));
      toggle.textContent = open ? "Close" : "Menu";
    }

    toggle.addEventListener("click", function () {
      var expanded = toggle.getAttribute("aria-expanded") === "true";
      setOpen(!expanded);
    });

    mobileNav.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        setOpen(false);
      });
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") {
        setOpen(false);
        toggle.focus();
      }
    });
  }

  /* ------------------------------------------------------------------------
     Index Page: Live 5-Step Encryption Reveal Pipeline
     ------------------------------------------------------------------------ */
  function initEncryptionPipeline() {
    var root = document.querySelector("[data-encryption-pipeline]");
    if (!root) return;

    var input = root.querySelector("#enc-sample-input");
    var refreshBtn = root.querySelector("[data-enc-refresh]");
    var nextBtn = root.querySelector("[data-enc-next]");
    var prevBtn = root.querySelector("[data-enc-prev]");
    var allBtn = root.querySelector("[data-enc-all]");
    var resetBtn = root.querySelector("[data-enc-reset]");
    var progressEl = root.querySelector("[data-enc-progress]");
    var steps = Array.from(root.querySelectorAll(".enc-step"));

    var revealedCount = 1;
    var saltBytes = getRandomBytes(16);
    var ivBytes = getRandomBytes(12);
    var latestRun = 0;

    function updateStepStates() {
      steps.forEach(function (step, index) {
        var isRevealed = index < revealedCount;
        var trigger = step.querySelector(".enc-step-trigger");
        var body = step.querySelector(".enc-step-body");
        var state = step.querySelector(".enc-step-state");

        step.classList.toggle("is-revealed", isRevealed);
        trigger.setAttribute("aria-expanded", String(isRevealed));
        if (isRevealed) {
          body.removeAttribute("hidden");
          state.textContent = "Revealed";
        } else {
          body.setAttribute("hidden", "");
          state.textContent = "Hidden";
        }
      });

      progressEl.textContent = revealedCount + " of " + steps.length + " steps revealed";
      nextBtn.disabled = revealedCount >= steps.length;
      prevBtn.disabled = revealedCount <= 0;
    }

    function setOutput(id, value) {
      var el = root.querySelector("#" + id);
      if (el) el.textContent = value;
    }

    function computePipeline() {
      var runId = ++latestRun;
      var secret = (input.value || "").trim() || "Cedar!River?48#Kite";
      var rawBytes = utf8Bytes(secret);

      setOutput("enc-out-plain", formatHexGroups(bytesToHex(rawBytes), 2, 72));
      setOutput("enc-meta-plain", rawBytes.length + " UTF-8 bytes");
      setOutput("enc-out-salt", formatHexGroups(bytesToHex(saltBytes), 4));
      setOutput("enc-meta-salt", "16 random bytes (128 bits)");
      setOutput("enc-out-iv", formatHexGroups(bytesToHex(ivBytes), 4));
      setOutput("enc-meta-iv", "12 unique bytes (96 bits)");
      setOutput("enc-out-key", "Deriving 256-bit key…");
      setOutput("enc-out-cipher", "Encrypting with AES-256-GCM…");

      var iterations = 100000;
      pbkdf2Hex(secret, saltBytes, iterations).then(function (derived) {
        if (runId !== latestRun) return;
        setOutput("enc-out-key", formatHexGroups(derived.hex, 4));
        setOutput(
          "enc-meta-key",
          derived.real
            ? "PBKDF2-SHA256 · 100,000 rounds · 256-bit key"
            : "Local KDF preview · 256-bit digest"
        );
        return encryptAesGcm(secret, derived.key, ivBytes, derived.hex);
      }).then(function (sealed) {
        if (!sealed || runId !== latestRun) return;
        setOutput(
          "enc-out-cipher",
          "Ciphertext: " +
            formatHexGroups(sealed.cipherHex, 4) +
            "\nAuth Tag:   " +
            formatHexGroups(sealed.tagHex, 4)
        );
        setOutput("enc-meta-cipher", sealed.mode + " · " + sealed.totalBytes + " sealed bytes");
      });
    }

    steps.forEach(function (step, index) {
      var trigger = step.querySelector(".enc-step-trigger");
      trigger.addEventListener("click", function () {
        if (step.classList.contains("is-revealed")) {
          if (index === revealedCount - 1) {
            revealedCount = index;
          } else {
            step.classList.remove("is-revealed");
            trigger.setAttribute("aria-expanded", "false");
            step.querySelector(".enc-step-body").setAttribute("hidden", "");
            step.querySelector(".enc-step-state").textContent = "Hidden";
            return;
          }
        } else {
          revealedCount = Math.max(revealedCount, index + 1);
        }
        updateStepStates();
      });
    });

    nextBtn.addEventListener("click", function () {
      if (revealedCount < steps.length) {
        revealedCount += 1;
        updateStepStates();
      }
    });

    prevBtn.addEventListener("click", function () {
      if (revealedCount > 0) {
        revealedCount -= 1;
        updateStepStates();
      }
    });

    allBtn.addEventListener("click", function () {
      revealedCount = steps.length;
      updateStepStates();
    });

    resetBtn.addEventListener("click", function () {
      revealedCount = 1;
      updateStepStates();
    });

    refreshBtn.addEventListener("click", function () {
      saltBytes = getRandomBytes(16);
      ivBytes = getRandomBytes(12);
      computePipeline();
    });

    var debounceTimer = null;
    input.addEventListener("input", function () {
      window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(computePipeline, 180);
    });

    updateStepStates();
    computePipeline();
  }

  /* ------------------------------------------------------------------------
     Audit Page: Password Strength Auditor + Generator + Readiness Checklist
     ------------------------------------------------------------------------ */
  var WORD_LIST = [
    "anchor", "arbor", "atlas", "badge", "basalt", "beacon", "birch", "boulder",
    "breeze", "bridge", "cairn", "canvas", "canyon", "cedar", "chalk", "cinder",
    "cipher", "clay", "clover", "cobalt", "compass", "copper", "coral", "crane",
    "crest", "dune", "ember", "falcon", "fennel", "ferry", "fjord", "flint",
    "forest", "gable", "garden", "garnet", "glade", "granite", "gravel", "harbor",
    "hazel", "hearth", "hemlock", "heron", "hollow", "indigo", "island", "ivory",
    "juniper", "keel", "kernel", "kettle", "lantern", "larch", "laurel", "ledger",
    "lichen", "linen", "lock", "maple", "marble", "meadow", "mortar", "moss",
    "needle", "nimbus", "nutmeg", "ochre", "olive", "orchard", "osprey", "otter",
    "pebble", "pepper", "pine", "plover", "poplar", "prism", "quartz", "quill",
    "ravine", "reed", "ridge", "river", "rowan", "saffron", "sage", "salmon",
    "sand", "shale", "sierra", "signal", "slate", "spruce", "summit", "tamarack",
    "thicket", "thistle", "timber", "topaz", "trestle", "umber", "valley", "vault",
    "willow", "wren", "yarrow", "zenith"
  ];

  var COMMON_PATTERNS = [
    "password", "qwerty", "asdfgh", "zxcvbn", "12345", "123456",
    "admin", "welcome", "letmein", "monkey", "dragon", "football",
    "abc123", "iloveyou", "master", "login", "school", "india"
  ];

  function formatDuration(seconds) {
    if (!isFinite(seconds) || seconds < 0.001) return "Instant (< 1 ms)";
    if (seconds < 1) return Math.round(seconds * 1000) + " ms";
    if (seconds < 60) return Math.round(seconds) + " seconds";
    var minutes = seconds / 60;
    if (minutes < 60) return Math.round(minutes) + " minutes";
    var hours = minutes / 60;
    if (hours < 24) return Math.round(hours) + " hours";
    var days = hours / 24;
    if (days < 365) return Math.round(days) + " days";
    var years = days / 365;
    if (years < 1000) return Math.round(years) + " years";
    if (years < 1e6) return Math.round(years / 1000) + "k years";
    if (years < 1e9) return (years / 1e6).toFixed(1) + "M years";
    if (years < 1e12) return (years / 1e9).toFixed(1) + "B years";
    return "Over 1 trillion years";
  }

  function analyzePassword(pwd) {
    var length = pwd.length;
    if (length === 0) {
      return null;
    }

    var hasLower = /[a-z]/.test(pwd);
    var hasUpper = /[A-Z]/.test(pwd);
    var hasDigit = /[0-9]/.test(pwd);
    var hasSymbol = /[^a-zA-Z0-9\s]/.test(pwd);
    var hasSpace = /\s/.test(pwd);

    var pool = 0;
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSymbol) pool += 32;
    if (hasSpace) pool += 1;
    if (pool === 0) pool = 1;

    var rawEntropy = length * Math.log2(pool);
    var lower = pwd.toLowerCase();
    var penalty = 0;
    var findings = [];

    if (length >= 16) {
      findings.push({ status: "pass", label: "Length", text: length + " characters gives strong brute-force resistance." });
    } else if (length >= 12) {
      findings.push({ status: "warn", label: "Length", text: length + " characters meets a baseline, though 16+ is safer." });
    } else {
      penalty += 14;
      findings.push({ status: "fail", label: "Length", text: "Only " + length + " characters. Short secrets fall rapidly to guessing." });
    }

    var classCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
    if (classCount >= 3 || (hasSpace && length >= 18)) {
      findings.push({ status: "pass", label: "Variety", text: "Uses " + classCount + " character groups" + (hasSpace ? " with phrase spacing." : ".") });
    } else if (classCount === 2) {
      findings.push({ status: "warn", label: "Variety", text: "Uses 2 character groups. Adding length or extra symbol types helps." });
    } else {
      penalty += 10;
      findings.push({ status: "fail", label: "Variety", text: "Uses only 1 character group, shrinking the search space." });
    }

    var matchedCommon = COMMON_PATTERNS.find(function (p) {
      return lower.indexOf(p) !== -1;
    });
    if (matchedCommon) {
      penalty += 22;
      findings.push({ status: "fail", label: "Pattern", text: "Contains a widely guessed word or keyboard sequence (\"" + matchedCommon + "\")." });
    }

    if (/(.)\1\1/.test(pwd)) {
      penalty += 8;
      findings.push({ status: "warn", label: "Repeat", text: "Contains three or more repeated characters in a row." });
    }

    if (/(19\d\d|20\d\d)/.test(pwd)) {
      penalty += 8;
      findings.push({ status: "warn", label: "Date", text: "Contains a year-like pattern that attackers try early." });
    }

    if (!matchedCommon && !/(.)\1\1/.test(pwd) && !/(19\d\d|20\d\d)/.test(pwd)) {
      findings.push({ status: "pass", label: "Patterns", text: "No common sequences, repeats, or calendar years detected." });
    }

    var effectiveEntropy = Math.max(4, Math.round(rawEntropy - penalty));
    var guesses = Math.pow(2, effectiveEntropy);

    var level = "weak";
    var verdictTitle = "Weak";
    var verdictSummary = "Vulnerable to automated guessing. Increase length or switch to a multi-word passphrase.";
    if (effectiveEntropy >= 75) {
      level = "resilient";
      verdictTitle = "Resilient";
      verdictSummary = "High resistance against modern offline cracking arrays. Keep it unique to one account.";
    } else if (effectiveEntropy >= 55) {
      level = "strong";
      verdictTitle = "Strong";
      verdictSummary = "Solid protection against typical attacks. Adding 1–2 extra words increases margin further.";
    } else if (effectiveEntropy >= 36) {
      level = "fair";
      verdictTitle = "Fair";
      verdictSummary = "Stops casual guessing but exposed to fast offline GPU rigs if leaked in a database breach.";
    }

    return {
      length: length,
      pool: pool,
      entropy: effectiveEntropy,
      level: level,
      verdictTitle: verdictTitle,
      verdictSummary: verdictSummary,
      findings: findings,
      times: {
        online: formatDuration(guesses / 10),
        gpu: formatDuration(guesses / 1e10),
        cluster: formatDuration(guesses / 1e12)
      }
    };
  }

  function initAuditTool() {
    var input = document.querySelector("#audit-password-input");
    if (!input) return;

    var toggleBtn = document.querySelector("[data-audit-toggle]");
    var clearBtn = document.querySelector("[data-audit-clear]");
    var sampleBtn = document.querySelector("[data-audit-sample]");
    var verdictPanel = document.querySelector("#audit-verdict");
    var verdictLabel = document.querySelector("#audit-verdict-label");
    var verdictBits = document.querySelector("#audit-verdict-bits");
    var verdictSummary = document.querySelector("#audit-verdict-summary");
    var mLength = document.querySelector("#metric-length");
    var mPool = document.querySelector("#metric-pool");
    var mEntropy = document.querySelector("#metric-entropy");
    var crackOnline = document.querySelector("#crack-online");
    var crackGpu = document.querySelector("#crack-gpu");
    var crackCluster = document.querySelector("#crack-cluster");
    var findingsList = document.querySelector("#audit-findings");

    var disclosureBtn = document.querySelector("[data-audit-hash-toggle]");
    var disclosureBody = document.querySelector("#audit-hash-panel");
    var hashFast = document.querySelector("#audit-hash-fast");
    var hashSlow = document.querySelector("#audit-hash-slow");
    var disclosureSalt = getRandomBytes(16);

    function renderAudit() {
      var pwd = input.value;
      var result = analyzePassword(pwd);

      if (!result) {
        verdictPanel.removeAttribute("data-level");
        verdictLabel.textContent = "Awaiting input";
        verdictBits.textContent = "0 bits";
        verdictSummary.textContent = "Type or generate a sample secret to evaluate strength locally.";
        mLength.textContent = "0";
        mPool.textContent = "0";
        mEntropy.textContent = "0 bits";
        crackOnline.textContent = "—";
        crackGpu.textContent = "—";
        crackCluster.textContent = "—";
        findingsList.innerHTML =
          '<li class="finding-row"><span class="finding-tag">Note</span><span>Evaluation happens only in browser memory. Nothing is saved or transmitted.</span></li>';
        if (disclosureBody && !disclosureBody.hasAttribute("hidden")) {
          hashFast.textContent = "Enter a sample secret above to preview its digest.";
          hashSlow.textContent = "Enter a sample secret above to preview its salted KDF output.";
        }
        return;
      }

      verdictPanel.setAttribute("data-level", result.level);
      var glyph =
        result.level === "weak" ? "▲ " : result.level === "fair" ? "◆ " : "✓ ";
      verdictLabel.textContent = glyph + result.verdictTitle;
      verdictBits.textContent = result.entropy + " bits";
      verdictSummary.textContent = result.verdictSummary;

      mLength.textContent = String(result.length);
      mPool.textContent = result.pool + " chars";
      mEntropy.textContent = result.entropy + " bits";
      crackOnline.textContent = result.times.online;
      crackGpu.textContent = result.times.gpu;
      crackCluster.textContent = result.times.cluster;

      findingsList.innerHTML = result.findings
        .map(function (item) {
          var cls =
            item.status === "pass"
              ? "is-pass"
              : item.status === "warn"
                ? "is-warn"
                : "is-fail";
          return (
            '<li class="finding-row">' +
            '<span class="finding-tag ' + cls + '">' + item.label + "</span>" +
            "<span>" + item.text + "</span>" +
            "</li>"
          );
        })
        .join("");

      if (disclosureBody && !disclosureBody.hasAttribute("hidden")) {
        updateHashPreview(pwd);
      }
    }

    function updateHashPreview(pwd) {
      if (!pwd) return;
      sha256Hex(utf8Bytes(pwd)).then(function (digest) {
        if (input.value === pwd) {
          hashFast.textContent = formatHexGroups(digest, 4);
        }
      });
      pbkdf2Hex(pwd, disclosureSalt, 60000).then(function (derived) {
        if (input.value === pwd) {
          hashSlow.textContent =
            "salt: " + formatHexGroups(bytesToHex(disclosureSalt), 4) + "\nkey:  " + formatHexGroups(derived.hex, 4);
        }
      });
    }

    input.addEventListener("input", renderAudit);

    toggleBtn.addEventListener("click", function () {
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      toggleBtn.textContent = show ? "Hide" : "Show";
    });

    clearBtn.addEventListener("click", function () {
      input.value = "";
      input.focus();
      renderAudit();
    });

    sampleBtn.addEventListener("click", function () {
      input.value = "Harbor-Quill-Lantern-48!";
      input.type = "text";
      toggleBtn.textContent = "Hide";
      renderAudit();
    });

    if (disclosureBtn && disclosureBody) {
      disclosureBtn.addEventListener("click", function () {
        var opening = disclosureBody.hasAttribute("hidden");
        if (opening) {
          disclosureBody.removeAttribute("hidden");
          disclosureBtn.setAttribute("aria-expanded", "true");
          disclosureBtn.textContent = "Hide Hash Comparison";
          updateHashPreview(input.value);
        } else {
          disclosureBody.setAttribute("hidden", "");
          disclosureBtn.setAttribute("aria-expanded", "false");
          disclosureBtn.textContent = "Reveal Hash Comparison";
        }
      });
    }

    renderAudit();

    /* Expose hook so generator can send output directly to auditor */
    window.__sendToAuditor = function (secret) {
      input.value = secret;
      input.type = "text";
      toggleBtn.textContent = "Hide";
      renderAudit();
      input.scrollIntoView({ behavior: "smooth", block: "center" });
      input.focus();
    };
  }

  function initPasswordGenerator() {
    var outputEl = document.querySelector("#gen-output");
    if (!outputEl) return;

    var modeBtns = Array.from(document.querySelectorAll("[data-gen-mode]"));
    var phraseControls = document.querySelector("#gen-phrase-controls");
    var stringControls = document.querySelector("#gen-string-controls");
    var wordRange = document.querySelector("#gen-words");
    var wordVal = document.querySelector("#gen-words-val");
    var capCheck = document.querySelector("#gen-capitalize");
    var numCheck = document.querySelector("#gen-add-number");
    var sepSelect = document.querySelector("#gen-separator");
    var lenRange = document.querySelector("#gen-length");
    var lenVal = document.querySelector("#gen-length-val");
    var strUpper = document.querySelector("#gen-upper");
    var strDigit = document.querySelector("#gen-digits");
    var strSymbol = document.querySelector("#gen-symbols");
    var generateBtn = document.querySelector("[data-gen-create]");
    var copyBtn = document.querySelector("[data-gen-copy]");
    var sendBtn = document.querySelector("[data-gen-send]");
    var feedback = document.querySelector("#gen-feedback");

    var mode = "phrase";
    var currentValue = "";

    function buildPassphrase() {
      var count = Number(wordRange.value);
      var sep = sepSelect.value === "space" ? " " : sepSelect.value;
      var words = [];
      for (var i = 0; i < count; i++) {
        var word = WORD_LIST[randomInt(WORD_LIST.length)];
        if (capCheck.checked) {
          word = word.charAt(0).toUpperCase() + word.slice(1);
        }
        words.push(word);
      }
      if (numCheck.checked) {
        words.push(String(10 + randomInt(90)));
      }
      return words.join(sep);
    }

    function buildRandomString() {
      var len = Number(lenRange.value);
      var chars = "abcdefghijkmnpqrstuvwxyz";
      if (strUpper.checked) chars += "ABCDEFGHJKLMNPQRSTUVWXYZ";
      if (strDigit.checked) chars += "23456789";
      if (strSymbol.checked) chars += "!@#$%^&*-_+=?";
      var result = [];
      for (var i = 0; i < len; i++) {
        result.push(chars.charAt(randomInt(chars.length)));
      }
      return result.join("");
    }

    function refresh() {
      wordVal.textContent = wordRange.value + " words";
      lenVal.textContent = lenRange.value + " chars";
      currentValue = mode === "phrase" ? buildPassphrase() : buildRandomString();
      outputEl.textContent = currentValue;
      feedback.textContent = "";
    }

    modeBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        mode = btn.getAttribute("data-gen-mode");
        modeBtns.forEach(function (b) {
          b.setAttribute("aria-pressed", String(b === btn));
        });
        phraseControls.hidden = mode !== "phrase";
        stringControls.hidden = mode !== "string";
        refresh();
      });
    });

    [wordRange, capCheck, numCheck, sepSelect, lenRange, strUpper, strDigit, strSymbol].forEach(
      function (el) {
        el.addEventListener("input", refresh);
        el.addEventListener("change", refresh);
      }
    );

    generateBtn.addEventListener("click", refresh);
    copyBtn.addEventListener("click", function () {
      copyText(currentValue, feedback, "");
    });
    sendBtn.addEventListener("click", function () {
      if (window.__sendToAuditor && currentValue) {
        window.__sendToAuditor(currentValue);
      }
    });

    refresh();
  }

  function initReadinessChecklist() {
    var container = document.querySelector("[data-checklist]");
    if (!container) return;

    var STORAGE_KEY = "cpv_guide_checklist_v1";
    var boxes = Array.from(container.querySelectorAll('input[type="checkbox"]'));
    var summary = document.querySelector("#checklist-summary");
    var resetBtn = document.querySelector("[data-checklist-reset]");

    function loadState() {
      try {
        var raw = localStorage.getItem(STORAGE_KEY);
        return raw ? JSON.parse(raw) : {};
      } catch (e) {
        return {};
      }
    }

    function saveState(state) {
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
      } catch (e) {
        /* ignore storage restrictions */
      }
    }

    function updateSummary() {
      var done = boxes.filter(function (b) {
        return b.checked;
      }).length;
      summary.textContent = done + " of " + boxes.length + " habits checked";
    }

    var state = loadState();
    boxes.forEach(function (box) {
      box.checked = Boolean(state[box.id]);
      box.addEventListener("change", function () {
        state[box.id] = box.checked;
        saveState(state);
        updateSummary();
      });
    });

    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        state = {};
        boxes.forEach(function (b) {
          b.checked = false;
        });
        saveState(state);
        updateSummary();
      });
    }

    updateSummary();
  }

  /* ------------------------------------------------------------------------
     Concepts Page: Multi-Stage Reveals & Sticky TOC Highlight
     ------------------------------------------------------------------------ */
  function initZkReveal() {
    var root = document.querySelector("[data-zk-reveal]");
    if (!root) return;

    var stages = Array.from(root.querySelectorAll(".zk-stage"));
    var nextBtn = root.querySelector("[data-zk-next]");
    var resetBtn = root.querySelector("[data-zk-reset]");
    var status = root.querySelector("[data-zk-status]");
    var count = 1;

    function sync() {
      stages.forEach(function (stage, i) {
        stage.classList.toggle("is-revealed", i < count);
      });
      status.textContent = "Stage " + count + " of " + stages.length + " revealed";
      nextBtn.disabled = count >= stages.length;
    }

    stages.forEach(function (stage, i) {
      stage.addEventListener("click", function () {
        count = Math.max(count, i + 1);
        sync();
      });
    });

    nextBtn.addEventListener("click", function () {
      if (count < stages.length) {
        count += 1;
        sync();
      }
    });

    resetBtn.addEventListener("click", function () {
      count = 1;
      sync();
    });

    sync();
  }

  function initSaltCompareReveal() {
    var root = document.querySelector("[data-salt-compare]");
    if (!root) return;

    var revealBtn = root.querySelector("[data-salt-reveal]");
    var resetBtn = root.querySelector("[data-salt-reset]");
    var input = root.querySelector("#salt-demo-input");
    var plainA = root.querySelector("#plain-hash-a");
    var plainB = root.querySelector("#plain-hash-b");
    var saltedA = root.querySelector("#salted-hash-a");
    var saltedB = root.querySelector("#salted-hash-b");
    var saltMetaA = root.querySelector("#salt-val-a");
    var saltMetaB = root.querySelector("#salt-val-b");

    function clearOutputs() {
      plainA.textContent = "Hidden — click Reveal Comparison";
      plainB.textContent = "Hidden — click Reveal Comparison";
      saltedA.textContent = "Hidden — click Reveal Comparison";
      saltedB.textContent = "Hidden — click Reveal Comparison";
      saltMetaA.textContent = "Pending unique salt";
      saltMetaB.textContent = "Pending unique salt";
    }

    revealBtn.addEventListener("click", function () {
      var secret = (input.value || "").trim() || "CampusLibrary2026";
      var saltA = getRandomBytes(16);
      var saltB = getRandomBytes(16);

      plainA.textContent = "Hashing…";
      plainB.textContent = "Hashing…";
      saltedA.textContent = "Deriving…";
      saltedB.textContent = "Deriving…";

      saltMetaA.textContent = "Salt A: " + formatHexGroups(bytesToHex(saltA), 4);
      saltMetaB.textContent = "Salt B: " + formatHexGroups(bytesToHex(saltB), 4);

      sha256Hex(utf8Bytes(secret)).then(function (digest) {
        plainA.textContent = formatHexGroups(digest, 4, 40);
        plainB.textContent = formatHexGroups(digest, 4, 40);
      });

      pbkdf2Hex(secret, saltA, 50000).then(function (resA) {
        saltedA.textContent = formatHexGroups(resA.hex, 4, 40);
      });
      pbkdf2Hex(secret, saltB, 50000).then(function (resB) {
        saltedB.textContent = formatHexGroups(resB.hex, 4, 40);
      });
    });

    resetBtn.addEventListener("click", clearOutputs);
    clearOutputs();
  }

  function initAuthStepReveal() {
    var root = document.querySelector("[data-auth-steps]");
    if (!root) return;

    var steps = Array.from(root.querySelectorAll(".enc-step"));
    var modeBtns = Array.from(root.querySelectorAll("[data-auth-mode]"));
    var nextBtn = root.querySelector("[data-auth-next]");
    var resetBtn = root.querySelector("[data-auth-reset]");

    var mode = "passkey";
    var revealed = 1;

    var CONTENT = {
      passkey: [
        { title: "01. Browser checks exact domain", sub: "Origin binding stops lookalike sites", body: "Your device checks the real domain name (for example, portal.example.org) before unlocking the key. A fake lookalike link cannot match the registered origin." },
        { title: "02. Server sends one-time challenge", sub: "Fresh random nonce per sign-in", body: "The site generates a random single-use byte string. Even if an attacker recorded yesterday's sign-in traffic, that reply fails today." },
        { title: "03. Private key signs inside your device", sub: "Secret key never leaves hardware", body: "After you unlock with PIN or biometrics, your device signs the challenge locally. Only the mathematical signature leaves the device." },
        { title: "04. Server verifies with public key", sub: "No shared password to steal", body: "The server confirms the signature using your stored public key. A database leak exposes zero reusable secrets." }
      ],
      sms: [
        { title: "01. You enter username and password", sub: "Shared secret travels on every login", body: "If the site is a convincing clone, the password is sent straight to the attacker's server." },
        { title: "02. Server texts a 6-digit code", sub: "Travels over legacy mobile networks", body: "A phishing page asks for that code in real time, or a SIM-swap attack redirects the message to another handset." },
        { title: "03. Code is typed into the login box", sub: "No automatic domain check", body: "Unlike a passkey, a typed 6-digit code cannot detect that you are standing on a fake website." },
        { title: "04. Risk window stays open until expiry", sub: "Replayable within 30–300 seconds", body: "Whoever holds both password and code within that short window can sign in as you from anywhere." }
      ]
    };

    function render() {
      var data = CONTENT[mode];
      steps.forEach(function (step, i) {
        var isOpen = i < revealed;
        step.classList.toggle("is-revealed", isOpen);
        step.querySelector(".enc-step-title").textContent = data[i].title;
        step.querySelector(".enc-step-sub").textContent = data[i].sub;
        step.querySelector(".enc-note").textContent = data[i].body;
        step.querySelector(".enc-step-trigger").setAttribute("aria-expanded", String(isOpen));
        step.querySelector(".enc-step-state").textContent = isOpen ? "Revealed" : "Hidden";
        if (isOpen) {
          step.querySelector(".enc-step-body").removeAttribute("hidden");
        } else {
          step.querySelector(".enc-step-body").setAttribute("hidden", "");
        }
      });
      nextBtn.disabled = revealed >= steps.length;
    }

    modeBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        mode = btn.getAttribute("data-auth-mode");
        revealed = 1;
        modeBtns.forEach(function (b) {
          b.setAttribute("aria-pressed", String(b === btn));
        });
        render();
      });
    });

    steps.forEach(function (step, i) {
      step.querySelector(".enc-step-trigger").addEventListener("click", function () {
        revealed = Math.max(revealed, i + 1);
        render();
      });
    });

    nextBtn.addEventListener("click", function () {
      if (revealed < steps.length) {
        revealed += 1;
        render();
      }
    });

    resetBtn.addEventListener("click", function () {
      revealed = 1;
      render();
    });

    render();
  }

  function initTocSpy() {
    var links = Array.from(document.querySelectorAll(".toc-link[href^='#']"));
    if (!links.length) return;

    var sections = links
      .map(function (link) {
        return document.querySelector(link.getAttribute("href"));
      })
      .filter(Boolean);

    function onScroll() {
      var scrollPos = window.scrollY + 130;
      var activeIndex = 0;
      for (var i = 0; i < sections.length; i++) {
        if (sections[i].offsetTop <= scrollPos) {
          activeIndex = i;
        }
      }
      links.forEach(function (link, i) {
        link.classList.toggle("is-active", i === activeIndex);
      });
    }

    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ------------------------------------------------------------------------
     Boot
     ------------------------------------------------------------------------ */
  document.addEventListener("DOMContentLoaded", function () {
    initNavigation();
    initEncryptionPipeline();
    initAuditTool();
    initPasswordGenerator();
    initReadinessChecklist();
    initZkReveal();
    initSaltCompareReveal();
    initAuthStepReveal();
    initTocSpy();
  });
})();
