// Page-wide motion: a faint drifting graph behind the content, blocks that rise into view, a
// header that lifts when the page scrolls. Decoration only: everything works and stays visible
// without it, and none of it runs when the system asks for reduced motion.
(function () {
  "use strict";
  var root = document.documentElement;
  var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // --- header -----------------------------------------------------------------------------

  function bindHeader() {
    var bar = document.querySelector(".topbar");
    if (!bar) return;
    var onScroll = function () { bar.classList.toggle("scrolled", window.scrollY > 8); };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  // --- blocks rise into view --------------------------------------------------------------

  function bindReveal() {
    if (still || !("IntersectionObserver" in window)) return;
    var blocks = document.querySelectorAll(".page > .panel, .page > section > .panel");
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("in");
        observer.unobserve(entry.target);
      });
    }, { threshold: 0.08, rootMargin: "0px 0px -30px 0px" });
    blocks.forEach(function (block, i) {
      block.classList.add("reveal");
      block.style.transitionDelay = (i % 4) * 70 + "ms";
      observer.observe(block);
    });
  }

  // --- background graph -------------------------------------------------------------------

  function startGraph() {
    if (still) return;
    var canvas = document.createElement("canvas");
    canvas.id = "bg-graph";
    canvas.setAttribute("aria-hidden", "true");
    document.body.prepend(canvas);
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    var ratio = Math.min(window.devicePixelRatio || 1, 2);
    var link = 190 * ratio;
    var width = 0, height = 0, nodes = [], rgb = "255,255,255", frame = 0;

    function readColour() {
      rgb = getComputedStyle(root).getPropertyValue("--glow").trim().replace(/\s+/g, "") || rgb;
    }

    function resize() {
      width = canvas.width = window.innerWidth * ratio;
      height = canvas.height = window.innerHeight * ratio;
      var count = Math.max(18, Math.min(42, Math.round((window.innerWidth * window.innerHeight) / 44000)));
      nodes = [];
      for (var i = 0; i < count; i++) {
        nodes.push({
          x: Math.random() * width, y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.12 * ratio, vy: (Math.random() - 0.5) * 0.12 * ratio,
          r: (Math.random() * 1.2 + 0.8) * ratio,
          hot: Math.random() < 0.15, phase: Math.random() * Math.PI * 2,
        });
      }
    }

    function draw(time) {
      frame = 0;
      ctx.clearRect(0, 0, width, height);
      ctx.lineWidth = 0.6 * ratio;
      for (var i = 0; i < nodes.length; i++) {
        var a = nodes[i];
        a.x += a.vx; a.y += a.vy;
        if (a.x < 0 || a.x > width) a.vx *= -1;
        if (a.y < 0 || a.y > height) a.vy *= -1;
        for (var j = i + 1; j < nodes.length; j++) {
          var b = nodes[j];
          var d = Math.hypot(a.x - b.x, a.y - b.y);
          if (d < link) {
            ctx.strokeStyle = "rgba(" + rgb + "," + (1 - d / link) * 0.12 + ")";
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
          }
        }
      }
      nodes.forEach(function (p) {
        if (p.hot) {
          var pulse = 0.5 + 0.5 * Math.sin(time * 0.0016 + p.phase);
          ctx.fillStyle = "rgba(" + rgb + "," + (0.3 + pulse * 0.4) + ")";
          ctx.beginPath(); ctx.arc(p.x, p.y, p.r * (1.5 + pulse * 0.7), 0, 6.2832); ctx.fill();
          ctx.strokeStyle = "rgba(" + rgb + "," + 0.1 * (1 - pulse) + ")";
          ctx.beginPath(); ctx.arc(p.x, p.y, p.r * (5 + pulse * 7), 0, 6.2832); ctx.stroke();
        } else {
          ctx.fillStyle = "rgba(" + rgb + ",0.2)";
          ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, 6.2832); ctx.fill();
        }
      });
      schedule();
    }

    // A hidden tab draws nothing.
    function schedule() {
      if (!frame && !document.hidden) frame = requestAnimationFrame(draw);
    }

    var resizeTimer = 0;
    window.addEventListener("resize", function () {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(resize, 200);
    });
    document.addEventListener("visibilitychange", schedule);
    new MutationObserver(readColour).observe(root, { attributes: true, attributeFilter: ["data-theme"] });
    readColour();
    resize();
    schedule();
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindHeader();
    bindReveal();
    startGraph();
  });
})();
