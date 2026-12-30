<script>
  // Signal Atlas: rotating-globe visualization for the Research page,
  // showing real sourced facts from the site's published research.
  // Geography is illustrative (a coarse 7-region model), not pinpoint-
  // accurate, and this is not live/real-time telemetry.
  (function () {
    var canvas = document.getElementById('atlasCanvas');
    if (!canvas) return;
    var ctx = canvas.getContext('2d');
    var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);

    function getColor(v) { return getComputedStyle(document.documentElement).getPropertyValue(v).trim(); }
    function hexToRgb(c) {
      if (c.indexOf('rgb') === 0) { var m = c.match(/[\d.]+/g); return { r: +m[0], g: +m[1], b: +m[2] }; }
      var h = c.replace('#', ''); if (h.length === 3) h = h.split('').map(function (x) { return x + x; }).join('');
      var n = parseInt(h, 16); return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
    }

    // only touch canvas.width/height when the size actually changed - on
    // mobile, scrolling toggles the browser's address bar which fires
    // window 'resize' events without the canvas's real box size changing;
    // resetting the backing store on every one of those causes visible
    // jank/reflow while scrolling
    function applySize(w, h) {
      if (w < 10 || h < 10) return;
      var newW = Math.round(w * dpr), newH = Math.round(h * dpr);
      if (canvas.width === newW && canvas.height === newH) return;
      canvas.width = newW;
      canvas.height = newH;
    }

    if ('ResizeObserver' in window) {
      // fires only on genuine element box-size changes, not on mobile
      // address-bar show/hide or other viewport-only quirks - but a real
      // layout transition (e.g. orientation change, or the browser chrome
      // animating in/out) can still fire several times in quick succession
      // as it settles. Debounce so only the FINAL size gets applied,
      // instead of every intermediate frame - applying each one in turn is
      // what produces the "expands then collapses" flicker on mobile.
      var resizeDebounce;
      var ro = new ResizeObserver(function (entries) {
        var box = entries[0].contentRect;
        clearTimeout(resizeDebounce);
        resizeDebounce = setTimeout(function () {
          applySize(box.width, box.height);
        }, 120);
      });
      ro.observe(canvas);
    } else {
      var resize = function () {
        requestAnimationFrame(function () {
          var rect = canvas.getBoundingClientRect();
          applySize(rect.width, rect.height);
        });
      };
      resize();
      window.addEventListener('resize', resize);
    }

    // rotating globe: continents as rough lat/lon regions, sampled into dots
    // on the sphere, projected orthographically each frame as it spins.
    // cx,cy reuse an equirectangular-style placement (0..1) purely as an
    // authoring convenience, converted once into lat/lon (radians)
    var landRegions = [
      { cx: 0.16, cy: 0.30, rx: 0.09, ry: 0.14, rot: -0.2, name: 'North America' },
      { cx: 0.12, cy: 0.20, rx: 0.05, ry: 0.06, rot: 0, name: 'North America' },
      { cx: 0.22, cy: 0.62, rx: 0.05, ry: 0.16, rot: 0.15, name: 'South America' },
      { cx: 0.47, cy: 0.24, rx: 0.045, ry: 0.06, rot: 0, name: 'Europe' },
      { cx: 0.49, cy: 0.48, rx: 0.07, ry: 0.16, rot: 0, name: 'Africa' },
      { cx: 0.63, cy: 0.26, rx: 0.14, ry: 0.10, rot: 0.05, name: 'Asia' },
      { cx: 0.72, cy: 0.38, rx: 0.08, ry: 0.09, rot: -0.1, name: 'Southeast Asia' },
      { cx: 0.80, cy: 0.68, rx: 0.05, ry: 0.035, rot: 0, name: 'Australia' }
    ];

    function toVec3(lat, lon) {
      return [Math.cos(lat) * Math.sin(lon), Math.sin(lat), Math.cos(lat) * Math.cos(lon)];
    }
    function regionCenter(r) { return [(0.5 - r.cy) * Math.PI, (r.cx - 0.5) * Math.PI * 2]; }

    var landDots = []; // array of unit vec3
    landRegions.forEach(function (r) {
      var center = regionCenter(r);
      var dlat = r.ry * Math.PI, dlon = r.rx * Math.PI * 2;
      var count = Math.floor((r.rx * r.ry) * 3200);
      for (var i = 0; i < count; i++) {
        var a = Math.random() * Math.PI * 2;
        var d = Math.sqrt(Math.random());
        var lx = Math.cos(a) * d * dlon;
        var ly = Math.sin(a) * d * dlat;
        var lon = center[1] + lx * Math.cos(r.rot) - ly * Math.sin(r.rot);
        var lat = center[0] + lx * Math.sin(r.rot) + ly * Math.cos(r.rot);
        lat = Math.max(-Math.PI / 2 + 0.05, Math.min(Math.PI / 2 - 0.05, lat));
        landDots.push(toVec3(lat, lon));
      }
    });

    // node hotspots: placed with a golden-angle spiral inside each landmass
    // (the same phyllotaxis pattern sunflower seeds/pinecones use) instead of
    // an even grid - organic, non-repeating spacing, still visually clustered
    // per continent
    var GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5)); // ~137.5 deg
    var nodes = []; // { vec: [x,y,z], region: string }
    landRegions.forEach(function (r, ri) {
      var center = regionCenter(r);
      var dlat = r.ry * Math.PI, dlon = r.rx * Math.PI * 2;
      var perRegion = 2 + (ri % 2); // 2-3 nodes per landmass
      for (var k = 0; k < perRegion; k++) {
        var idx = k + 1;
        var angle = idx * GOLDEN_ANGLE;
        var radius = Math.sqrt(idx / perRegion) * 0.62; // stay inside the blob
        var lx = Math.cos(angle) * radius * dlon;
        var ly = Math.sin(angle) * radius * dlat;
        var lon = center[1] + lx * Math.cos(r.rot) - ly * Math.sin(r.rot);
        var lat = center[0] + lx * Math.sin(r.rot) + ly * Math.cos(r.rot);
        nodes.push({ vec: toVec3(lat, lon), region: r.name });
      }
    });

    // rotate around the vertical (Y) axis - the globe's actual spin
    function rotY(v, a) {
      var c = Math.cos(a), s = Math.sin(a);
      return [v[0] * c + v[2] * s, v[1], -v[0] * s + v[2] * c];
    }
    function slerp(a, b, t) {
      var dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
      var theta = Math.acos(dot) * t;
      var rx = b[0] - a[0] * dot, ry = b[1] - a[1] * dot, rz = b[2] - a[2] * dot;
      var rl = Math.sqrt(rx * rx + ry * ry + rz * rz) || 1;
      rx /= rl; ry /= rl; rz /= rl;
      var cosT = Math.cos(theta), sinT = Math.sin(theta);
      return [a[0] * cosT + rx * sinT, a[1] * cosT + ry * sinT, a[2] * cosT + rz * sinT];
    }

    var arcs = [];
    var eventCount = 0;
    var feedEl = document.getElementById('atlasFeed');
    var evCountEl = document.getElementById('atlasEvents');
    var arcCountEl = document.getElementById('atlasArcs');

    // real, sourced campaigns already published on this site - not
    // fabricated live telemetry. Region pairs are the closest match in this
    // globe's coarse 7-region geography to what's actually documented in
    // each write-up (exact attacker/victim geolocation isn't always public,
    // so these are illustrative placements of real, cited facts, not claims
    // of precise coordinates)
    var realEvents = [
      { text: 'The Gentlemen - RDP/VPN intrusion (Russian-speaking origin, 77 countries hit)', from: 'Europe', to: 'North America' },
      { text: 'The Gentlemen - AnyDesk/PsExec lateral movement', from: 'Europe', to: 'Asia' },
      { text: 'ShinyHunters/UNC6240 - PeopleSoft RCE (Oracle, US vendor)', from: 'North America', to: 'Southeast Asia' },
      { text: 'ShinyHunters/UNC6240 - university campus breach (UK/Malaysia/China)', from: 'North America', to: 'Europe' },
      { text: 'Sapphire Sleet - npm postinstall payload (Microsoft attribution)', from: 'Asia', to: 'North America' },
      { text: 'Sapphire Sleet - wallet-extension credential theft', from: 'Asia', to: 'Southeast Asia' },
      { text: 'Storm-1175 - N-central auth bypass, StormEncryptor deploy (China-linked, Microsoft)', from: 'Asia', to: 'North America' },
      { text: 'CRPx0 - OnlyFans-lure ransomware (.ru C2 infra, hit US/Turkey hardest)', from: 'Europe', to: 'North America' },
      { text: 'Gunra - Fortinet auth-bypass RaaS (US/South Korea joint advisory)', from: 'Asia', to: 'North America' },
      { text: 'CVE-2026-59310 vCenter RCE - China-nexus actor (QUIRSO), Germany hardest hit', from: 'Asia', to: 'Europe' },
      { text: 'Famous Chollima/Jasper Sleet - DPRK IT worker fraud, 47% of US tech-sector state activity', from: 'Asia', to: 'North America' },
      { text: 'UNC6671 - vishing/AiTM extortion (Russia-hosted C2 infra) hit US hedge funds & PE firms', from: 'Europe', to: 'North America' },
      { text: 'Storm-2945/Midnight Blizzard - CaptiveCrunch hotel Wi-Fi hijack (Russia SVR, Microsoft)', from: 'Europe', to: 'North America' },
      { text: 'Lazarus - AFD.sys zero-day (CVE-2026-68820), DPRK hit defense firms in Europe/India', from: 'Asia', to: 'Europe' },
      { text: 'INC Ransom - SonicWall SMA1000 zero-day chain (Russian-speaking group), hit US/Australia', from: 'Europe', to: 'Australia' },
      { text: 'Exilware/BraZetsu - Brazilian IAB targets LATAM & Iberia (Group-IB attribution)', from: 'South America', to: 'Europe' },
      { text: 'UTA0560 - GRIMWEDGE via chained Chrome/Windows 0-days (China-linked, hit US NGOs)', from: 'Asia', to: 'North America' },
      { text: 'PaperCut AI-agent swarm - Russian-speaking actor (GreyNoise), US hit hardest of 48 countries', from: 'Europe', to: 'North America' },
      { text: 'CVE-2026-76466 Cisco Expressway root RCE - Russian org breached via static cluster cookie (F6)', from: 'North America', to: 'Europe' },
      { text: 'Mirage Kitten/UNC1549 - fake-recruiter RATs (Iran), hit aviation/fintech in Egypt & Ethiopia', from: 'Asia', to: 'Africa' },
      { text: 'Qilin - PAN-OS/Check Point VPN 0-day (Russian-speaking RaaS), 370+ N. America hits H1 2026', from: 'Europe', to: 'North America' },
      { text: 'Clop - PTC Windchill/FlexPLM RCE (CIS-based group), hit GE, Philips, Shell (CVE-2026-12569)', from: 'Europe', to: 'North America' },
      { text: 'PivotC2 - FortiOS CAPWAP RCE (Russian-speaking crew), 178 FortiGates hit, US worst-hit (SOCRadar)', from: 'Europe', to: 'North America' },
      { text: 'CVE-2026-7273 - Zyxel GS1900 switch RCE (Chinese-speaking actor), 996 switches hit, Italy worst-hit (GreyNoise)', from: 'Asia', to: 'Europe' },
      { text: 'Orova - ESXi ransomware debut, victims concentrated in US with Hong Kong/Taiwan clusters', from: 'North America', to: 'Asia' },
      { text: 'TA419 - BitB/AiTM phishing of US AI policy researchers (China-aligned, Proofpoint)', from: 'Asia', to: 'North America' },
      { text: 'APT31/JungleBamboo - fake-Gemini LONGTALE extension, hit US mining/commodity firms', from: 'Asia', to: 'North America' },
      { text: 'UAT-11587 - Antino backdoor abuses Outlook/OneDrive C2 (China-nexus, Cisco Talos)', from: 'Asia', to: 'Southeast Asia' },
      { text: 'Warlock/Longlegs/Storm-2603 - SharePoint ToolShell RaaS (China-nexus), hit water/telecom/gov in LatAm (Symantec)', from: 'Asia', to: 'South America' },
      { text: 'Nimbus Manticore/UNC1549 - wtsapi32.dll backdoor sideload (Iran IRGC), expands to Europe (Group-IB)', from: 'Asia', to: 'Europe' },
      { text: 'UNC6508 - INFINITERED REDCap backdoor (PRC-nexus, GTIG), hit US/Canada medical research', from: 'Asia', to: 'North America' },
      { text: 'Flax Typhoon - MicroScan scanning hit a US power company (China-nexus, DOJ/FBI seizure)', from: 'Asia', to: 'North America' },
      { text: 'NetScaler 0-days - WHIPSHOT/SLAPSHOT implants hit govt/finance (N. America, Europe)', from: 'North America', to: 'Europe' },
      { text: 'Star Blizzard - RedFlick/CosmicPulse backdoor (Russian FSB Centre 18), 100+ orgs hit in US/UK', from: 'Europe', to: 'North America' },
      { text: 'Midnight Mimosa - Shenzhen-made Android firmware malware, 150+ countries hit', from: 'Asia', to: 'North America' },
      { text: 'XWorm Reborn - leaked-builder RAT, financial-sector hits concentrated in India & Brazil (Netskope)', from: 'Asia', to: 'South America' },
      { text: 'ARMORY CASTLE/UNC5221 - BeyondTrust 0-day, CVE-2026-102764 (PRC-nexus, Mandiant/GTIG)', from: 'Asia', to: 'North America' },
      { text: 'INC Ransom/Tarnished Scorpius - CVE-2026-0257 GlobalProtect bypass (Unit 42)', from: 'Europe', to: 'North America' },
      { text: 'FamousSparrow - SparroWocky backdoor hits Latin American govts (China-aligned, ESET)', from: 'Asia', to: 'South America' },
      { text: 'Iran MOIS - CHOSEN BRICK spyware, Telegram C2, hit UK/US/NL dissidents (NCSC/FBI/AIVD)', from: 'Asia', to: 'Europe' },
      { text: 'ARTEX - agentic AI pentest tool used vs S. Korean banks (China-linked, CrowdStrike)', from: 'Asia', to: 'Southeast Asia' },
      { text: 'VAPOR PANDA - ARTEX AI-agent campaign hit Latin American foreign ministries (CrowdStrike)', from: 'Asia', to: 'South America' },
      { text: 'Rogue agentic AI op (Russian-speaking) - /pentest-setup Claude Code hit a US CRM vendor (CrowdStrike)', from: 'Europe', to: 'North America' },
      { text: 'APT29 - hijacked Plerdy analytics script serves N-day mobile exploits (Sekoia)', from: 'Europe', to: 'North America' },
      { text: 'Turla/Secret Blizzard - Cereal hijacks Exchange mail (Russia FSB), hit Kazakhstan govt', from: 'Europe', to: 'Asia' },
      { text: 'Bitter/TA397 - PapRAT backdoor hits South Asia govt/energy, traces in S. Korea (Fortinet)', from: 'Asia', to: 'Southeast Asia' },
      { text: 'ShadowCloud - GitDoor/GraphDoor cloud C2 (Chinese-speaking actor suspected, Kaspersky)', from: 'Asia', to: 'Africa' },
      { text: 'AuditTeam - OpsAgent BYOVD ransomware hit orgs in China, Finland, Italy, Senegal (Kaspersky)', from: 'Asia', to: 'Africa' },
      { text: 'UNK_DeadDrop/Trigram - antd-img-crop GitHub hijack (DPRK), hit AI/Web3 devs in Europe & US (Stormshield)', from: 'Asia', to: 'Europe' },
      { text: 'YAM Store/Storm-3119 - Chinese-speaking IAB, 1B+ phishing msgs hit US/Japan', from: 'Asia', to: 'North America' },
      { text: 'ARMORY CASTLE/UNC5221 - PHP2Shell-to-root chain hits Check Point gateways in Israel (Check Point Research)', from: 'Asia', to: 'Asia' },
      { text: 'MONAI Label 0-day - Cairn AI agents rooted a university server (China-nexus, Amazon)', from: 'Asia', to: 'Asia' },
      { text: 'Caspian Raven - Plink/cloudflared tunnels steal Exchange mail (Russia-aligned)', from: 'Europe', to: 'Asia' },
      { text: 'UAT-7810 - LapDogs ORB network (China-nexus) leases router infra to Taiwan-focused UAT-5918', from: 'Asia', to: 'Asia' },
      { text: 'Patchwork - BADNEWS backdoor (India-nexus) hit 123 orgs, 100+ in Pakistan (Group-IB)', from: 'Asia', to: 'Asia' },
      { text: 'Rusty Boots - RandReaper UEFI wiper (Iran-aligned, ESET) hit an Israeli defense-linked firm', from: 'Asia', to: 'Asia' },
      { text: 'PLUME CASTLE - FLASHHILL NetScaler bootkit survives firmware upgrades (China-linked, GTIG)', from: 'Asia', to: 'North America' },
      { text: 'Emperador/Imperialis - SystemKiller BYOVD hits Asia financial firm, pivots to sister company (Symantec)', from: 'Europe', to: 'Asia' },
      { text: 'StormBamboo/Evasive Panda - Nepal/Tibet flood-lure phishing hits 200+ orgs (Volexity)', from: 'Asia', to: 'Asia' },
      { text: 'Storm-2453/Secret Blizzard - ShadowWraith backdoor (Russia FSB) hits Asia/Mideast (Microsoft)', from: 'Europe', to: 'Asia' }
    ];

    // only spawn between nodes that are currently on the visible hemisphere -
    // otherwise the arc's path gets clipped by the globe's edge and the ray
    // appears to start from empty space instead of a real point
    function isVisible(vec) { return rotY(vec, rotation)[2] > 0.08; }

    var eventCursor = 0;

    function spawnArc() {
      var visible = nodes.filter(function (n) { return isVisible(n.vec); });
      if (visible.length < 2) return;

      // walk the real-events list in order (not random) so every campaign
      // gets equal airtime, starting from a random offset each page load
      for (var tries = 0; tries < realEvents.length; tries++) {
        var ev = realEvents[(eventCursor + tries) % realEvents.length];
        var fromNodes = visible.filter(function (n) { return n.region === ev.from; });
        var toNodes = visible.filter(function (n) { return n.region === ev.to; });
        if (!fromNodes.length || !toNodes.length) continue;

        eventCursor = (eventCursor + tries + 1) % realEvents.length;
        var na = fromNodes[Math.floor(Math.random() * fromNodes.length)];
        var nb = toNodes[Math.floor(Math.random() * toNodes.length)];

        arcs.push({ a: na.vec, b: nb.vec, t: 0, speed: 0.006 + Math.random() * 0.006, life: 1 });
        eventCount++;
        if (evCountEl) evCountEl.textContent = eventCount;
        if (feedEl) feedEl.innerHTML = '<span>[' + new Date().toISOString().substr(11, 8) + ']</span> <b>' + ev.text + '</b>';
        return;
      }
      // none of the real events currently have both endpoints visible -
      // just wait for the globe to rotate rather than spawning anything
    }

    // spawn cadence walks a golden-ratio progression rather than a flat
    // interval - each gap is the previous one scaled by 1/phi or phi
    // (chosen per-step), so arcs arrive in bursts and lulls, never metronomic
    var PHI = 1.6180339887498949;
    var spawnTimer = 0;
    var nextSpawnAt = 18;
    function nextGap() {
      var base = 14 + Math.random() * 10;
      return Math.random() < 0.5 ? base / PHI : base * (PHI - 1);
    }

    var rotation = 0;
    var ROT_SPEED = 0.0013; // slow, majestic - one full spin in ~80s at 60fps

    function draw() {
      var w = canvas.width, h = canvas.height;
      // defense in depth: never let a degenerate canvas size (mid-resize,
      // mid-reflow) propagate into the projection math - just skip the
      // frame and try again next tick instead of drawing garbage or
      // throwing and killing the animation loop
      if (w < 10 || h < 10) {
        rotation += ROT_SPEED;
        if (!reduceMotion) requestAnimationFrame(draw);
        return;
      }
      ctx.clearRect(0, 0, w, h);

      var cx = w / 2, cy = h / 2;
      var R = Math.min(w, h) * 0.42;

      var dotColor = getColor('--dot');
      var borderColor = getColor('--border-strong');
      var gridColor = getColor('--grid-line');
      var accentRgb = hexToRgb(getColor('--accent-text'));
      var rayRgb = { r: 255, g: 61, b: 48 }; // beaming rays: hot red
      var raySolid = 'rgb(' + rayRgb.r + ',' + rayRgb.g + ',' + rayRgb.b + ')';

      function proj(v) {
        var rv = rotY(v, rotation);
        return { x: cx + R * rv[0], y: cy - R * rv[1], z: rv[2] };
      }
      function visAlpha(z) { return Math.max(0, Math.min(1, (z + 0.12) / 0.45)); }

      // small 4-point star/sparkle - alternating outer/inner radius, cheap
      // to draw at scale and reads distinctly from a plain dot even tiny
      function drawStar(x, y, r, alpha, color) {
        var outer = r, inner = r * 0.4;
        ctx.beginPath();
        for (var i = 0; i < 8; i++) {
          var rad = (i % 2 === 0) ? outer : inner;
          var ang = (Math.PI / 4) * i - Math.PI / 2;
          var px = x + Math.cos(ang) * rad, py = y + Math.sin(ang) * rad;
          if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.closePath();
        ctx.fillStyle = color;
        ctx.globalAlpha = alpha;
        ctx.fill();
        ctx.globalAlpha = 1;
      }

      // globe silhouette (orthographic projection of a sphere's edge is
      // always a circle, so this alone doesn't need to rotate)
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.strokeStyle = borderColor;
      ctx.lineWidth = 1.2 * dpr;
      ctx.stroke();

      // latitude graticule - flattened ellipses, a common cheat to suggest
      // curvature in an orthographic view (true ortho would render as flat
      // lines, which reads as broken rather than "globe")
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1 * dpr;
      [-0.75, -0.41, 0, 0.41, 0.75].forEach(function (lat) {
        var ey = cy - R * Math.sin(lat);
        var erx = R * Math.cos(lat);
        ctx.beginPath();
        ctx.ellipse(cx, ey, erx, erx * 0.22, 0, 0, Math.PI * 2);
        ctx.stroke();
      });

      // landmass dots, drawn as tiny stars
      landDots.forEach(function (v) {
        var p = proj(v);
        var a = visAlpha(p.z);
        if (a <= 0.02) return;
        drawStar(p.x, p.y, 1.7 * dpr, a, dotColor);
      });

      // node hotspots
      nodes.forEach(function (n) {
        n.proj = proj(n.vec);
        var a = visAlpha(n.proj.z);
        if (a <= 0.02) return;
        ctx.beginPath();
        ctx.arc(n.proj.x, n.proj.y, 1.8 * dpr, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(' + accentRgb.r + ',' + accentRgb.g + ',' + accentRgb.b + ',' + (0.5 * a) + ')';
        ctx.fill();
      });

      // arcs: great-circle path (slerp) between two node vectors, with a
      // radial "lift" bulge at the midpoint so it reads as flying over the
      // globe's surface rather than burrowing through it
      arcs = arcs.filter(function (arc) { return arc.life > 0; });
      arcs.forEach(function (arc) {
        arc.t += arc.speed;
        if (arc.t > 1) { arc.t = 1; arc.life -= 0.03; }

        function pointAt(t) {
          var s = slerp(arc.a, arc.b, t);
          var bulge = 1 + 0.22 * Math.sin(t * Math.PI);
          return proj([s[0] * bulge, s[1] * bulge, s[2] * bulge]);
        }

        ctx.beginPath();
        var steps = 28;
        var started = false;
        for (var i = 0; i <= steps; i++) {
          var tt = (i / steps) * arc.t;
          var pt = pointAt(tt);
          var a = visAlpha(pt.z) * arc.life;
          if (a <= 0.03) { started = false; continue; }
          if (!started) { ctx.moveTo(pt.x, pt.y); started = true; }
          else ctx.lineTo(pt.x, pt.y);
        }
        ctx.strokeStyle = 'rgba(' + rayRgb.r + ',' + rayRgb.g + ',' + rayRgb.b + ',' + (0.6 * arc.life) + ')';
        ctx.lineWidth = 1 * dpr;
        ctx.stroke();

        if (arc.t < 1) {
          var head = pointAt(arc.t);
          var ha = visAlpha(head.z);
          if (ha > 0.05) {
            ctx.beginPath();
            ctx.shadowColor = raySolid;
            ctx.shadowBlur = 9;
            ctx.fillStyle = raySolid;
            ctx.globalAlpha = ha;
            ctx.arc(head.x, head.y, 2 * dpr, 0, Math.PI * 2);
            ctx.fill();
            ctx.shadowBlur = 0;
            ctx.globalAlpha = 1;
          }
        }
      });

      if (arcCountEl) arcCountEl.textContent = arcs.length;

      spawnTimer++;
      if (spawnTimer > nextSpawnAt) {
        if (arcs.length < 9) spawnArc();
        spawnTimer = 0;
        nextSpawnAt = nextGap();
      }

      rotation += ROT_SPEED;
      if (!reduceMotion) requestAnimationFrame(draw);
    }

    for (var i = 0; i < 3; i++) spawnArc();
    draw();
  })();
</script>
