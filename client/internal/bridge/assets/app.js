// wssh browser bridge page (SPEC 10, stage 3). It fetches the request from
// wssh, has a NEAR wallet (NEAR Connect) or a Solana extension (Wallet
// Standard) sign it, and posts the result back. wssh verifies the result
// itself, so nothing here is trusted.
"use strict";

(function () {
  var $ = function (id) { return document.getElementById(id); };
  var req = null;
  var busy = false;
  var finished = false;

  function status(text, cls) {
    var s = $("status");
    s.textContent = text;
    s.className = cls || "";
  }

  function buttons(disabled) {
    var bs = document.querySelectorAll("button");
    for (var i = 0; i < bs.length; i++) bs[i].disabled = disabled;
  }

  function errorText(e) {
    if (e && typeof e.message === "string" && e.message) return e.message;
    return String(e);
  }

  function finish(result) {
    if (finished) return Promise.resolve();
    finished = true;
    buttons(true);
    return fetch("result", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(result),
      cache: "no-store",
    }).then(function (r) {
      if (!r.ok) throw new Error("wssh did not accept the result (HTTP " + r.status + ")");
      if (result.error) status("Cancelled. You can close this tab.", "err");
      else status("Done. Return to the terminal; you can close this tab.", "ok");
    }).catch(function (e) {
      status("Could not reach wssh: " + errorText(e) + ". It may have timed out; run it again.", "err");
    });
  }

  // run guards a wallet action: one at a time, errors shown, retry allowed.
  function run(label, fn) {
    if (busy || finished) return;
    busy = true;
    buttons(true);
    status(label + "…");
    Promise.resolve().then(fn).then(function (result) {
      busy = false;
      return finish(result);
    }, function (e) {
      busy = false;
      buttons(false);
      status("The wallet failed: " + errorText(e) + ". Try again or choose another wallet.", "err");
    });
  }

  function hexBytes(h) {
    var b = new Uint8Array(h.length / 2);
    for (var i = 0; i < b.length; i++) b[i] = parseInt(h.substr(i * 2, 2), 16);
    return b;
  }

  function base64(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function wantedAccount(ns) {
    if (!req.account) return "";
    var p = ns + ":";
    return req.account.indexOf(p) === 0 ? req.account.slice(p.length) : "";
  }

  // --- NEAR (NEAR Connect) ---------------------------------------------------

  var connector = null;

  function signNear() {
    if (!connector) {
      connector = new window.NearConnect.NearConnector({
        network: "mainnet",
        features: { signMessage: true },
        footerBranding: null,
      });
    }
    return connector.connect().then(function (wallet) {
      var params = { message: req.message, recipient: req.recipient, nonce: hexBytes(req.nonce) };
      var want = wantedAccount("near");
      if (want) params.signerId = want;
      return wallet.signMessage(params);
    }).then(function (s) {
      if (!s || !s.signature || !s.accountId || !s.publicKey) throw new Error("the wallet returned no signature");
      return { namespace: "near", account: String(s.accountId), signature: String(s.signature), publicKey: String(s.publicKey) };
    });
  }

  // --- Solana (Wallet Standard) ----------------------------------------------

  var solanaWallets = [];

  function usableSolana(w) {
    var f = w && w.features;
    if (!f || !f["standard:connect"] || (req.mode === "sign" && !f["solana:signMessage"])) return false;
    var chains = w.chains || [];
    for (var i = 0; i < chains.length; i++) if (String(chains[i]).indexOf("solana:") === 0) return true;
    return false;
  }

  function addSolanaButton(w) {
    var b = document.createElement("button");
    b.type = "button";
    if (typeof w.icon === "string" && w.icon.indexOf("data:image/") === 0) {
      var img = document.createElement("img");
      img.src = w.icon;
      img.alt = "";
      b.appendChild(img);
    }
    b.appendChild(document.createTextNode(String(w.name || "Solana wallet")));
    b.disabled = busy || finished;
    b.addEventListener("click", function () { run("Waiting for " + w.name, function () { return signSolana(w); }); });
    $("solana-wallets").appendChild(b);
    $("solana-none").hidden = true;
  }

  function register() {
    for (var i = 0; i < arguments.length; i++) {
      var w = arguments[i];
      if (solanaWallets.indexOf(w) >= 0) continue;
      solanaWallets.push(w);
      if (req && req.chains.indexOf("solana") >= 0 && usableSolana(w)) addSolanaButton(w);
    }
    return function () {};
  }

  function signSolana(w) {
    return w.features["standard:connect"].connect().then(function (out) {
      var accounts = (out && out.accounts) || w.accounts || [];
      var want = wantedAccount("solana");
      var acct = null;
      for (var i = 0; i < accounts.length; i++) {
        if (!want || accounts[i].address === want) { acct = accounts[i]; break; }
      }
      if (!acct) throw new Error(want ? "the wallet did not share " + want : "the wallet shared no account");
      if (req.mode === "identify") return { namespace: "solana", account: String(acct.address) };
      var msg = new TextEncoder().encode(req.message);
      return w.features["solana:signMessage"].signMessage({ account: acct, message: msg }).then(function (res) {
        var r = res && res[0];
        if (!r || !r.signature) throw new Error("the wallet returned no signature");
        return { namespace: "solana", account: String(acct.address), signature: base64(r.signature) };
      });
    });
  }

  // --- start -----------------------------------------------------------------

  // Wallet Standard handshake, both directions: wallets that loaded first
  // answer app-ready, wallets that load later dispatch register-wallet.
  window.addEventListener("wallet-standard:register-wallet", function (e) {
    try { e.detail({ register: register }); } catch (err) { /* a broken wallet */ }
  });
  try {
    window.dispatchEvent(new CustomEvent("wallet-standard:app-ready", { detail: Object.freeze({ register: register }) }));
  } catch (err) { /* ignore */ }

  $("cancel").addEventListener("click", function () {
    if (!finished) finish({ namespace: "", account: "", error: "cancelled by the user" });
  });

  fetch("request", { cache: "no-store" }).then(function (r) {
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
  }).then(function (r) {
    req = r;
    $("title").textContent = req.title;
    if (req.message) {
      $("message").textContent = req.message;
      $("message-box").hidden = false;
    }
    if (req.chains.indexOf("near") >= 0) {
      $("near").hidden = false;
      $("near-button").addEventListener("click", function () { run("Waiting for the NEAR wallet", signNear); });
    }
    if (req.chains.indexOf("solana") >= 0) {
      $("solana").hidden = false;
      for (var i = 0; i < solanaWallets.length; i++) if (usableSolana(solanaWallets[i])) addSolanaButton(solanaWallets[i]);
    }
  }).catch(function (e) {
    finished = true;
    buttons(true);
    status("This page is no longer valid (" + errorText(e) + "). Run wssh again.", "err");
  });
})();
