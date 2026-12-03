/**
 * CyberSight — Enterprise SVG Charting Engine
 * Zero-dependency, responsive SVG charts engineered for cybersecurity analytics.
 * Supports dynamic theme switching (Ubuntu typography & authoritative severity palette).
 */
window.CyberSightCharts = (function() {
  'use strict';

  var THEME_LIGHT = {
    critical: '#B42318',
    high:     '#DC6803',
    medium:   '#D69E19',
    low:      '#16A36A',
    info:     '#3976C8',
    cyan:     '#0D9488',
    sky:      '#2563EB',
    surface:  '#FFFFFF',
    surfaceSecondary: '#E9EEF5',
    surfaceTertiary:  '#DFE6F0',
    bg:       '#F4F6FA',
    border:   '#D8E0EA',
    text:     '#172B45',
    muted:    '#52647A',
    mutedSubtle: '#8190A3',
    // Fallback aliases for legacy templates
    charcoal: '#1E293B',
    deep:     '#0F172A',
    taupe:    '#0D9488',
    stone:    '#D8E0EA'
  };

  var THEME_DARK = {
    critical: '#EF4444',
    high:     '#F97316',
    medium:   '#F59E0B',
    low:      '#22C55E',
    info:     '#60A5FA',
    cyan:     '#14B8A6',
    sky:      '#3B82F6',
    surface:  '#151F2B',
    surfaceSecondary: '#1B2735',
    surfaceTertiary:  '#223142',
    bg:       '#0B1119',
    border:   '#293747',
    text:     '#E7EDF5',
    muted:    '#94A3B8',
    mutedSubtle: '#64748B',
    // Fallback aliases
    charcoal: '#1E293B',
    deep:     '#0B1119',
    taupe:    '#14B8A6',
    stone:    '#293747'
  };

  function isDark() {
    return document.documentElement.getAttribute('data-theme') === 'dark';
  }

  function getPalette() {
    return isDark() ? THEME_DARK : THEME_LIGHT;
  }

  // Registry for automatic theme-aware re-rendering
  var chartRegistry = {};

  function createSvg(container, width, height) {
    container.innerHTML = '';
    var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 ' + width + ' ' + height);
    svg.setAttribute('width', '100%');
    svg.setAttribute('height', '100%');
    svg.style.maxHeight = height + 'px';
    svg.classList.add('chart-svg');
    container.appendChild(svg);
    return svg;
  }

  function renderDonut(containerId, data, options) {
    var container = document.getElementById(containerId);
    if (!container) return;
    options = options || {};
    chartRegistry[containerId] = { type: 'donut', data: data, options: options };

    var pal = getPalette();
    var width = options.width || 340;
    var height = options.height || 220;
    var total = 0;
    data.forEach(function(d) { total += (d.value || 0); });

    if (total === 0) {
      container.innerHTML = '<div style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:' + height + 'px;color:' + pal.muted + ';font-family:Ubuntu,sans-serif;font-size:0.85rem;"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" style="margin-bottom:6px;opacity:0.6;"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>No data recorded</div>';
      return;
    }

    var svg = createSvg(container, width, height);
    
    // Balanced layout: donut on left, legend on right
    var hasLegend = !options.hideLegend;
    var donutW = hasLegend ? Math.min(width * 0.48, height) : width;
    var cx = hasLegend ? (donutW / 2 + 10) : (width / 2);
    var cy = height / 2;
    var radius = Math.min(donutW / 2, cy) - 14;
    var innerRadius = radius * 0.65;

    var startAngle = -Math.PI / 2; // Start from top 12 o'clock
    data.forEach(function(item) {
      if (!item.value || item.value <= 0) return;
      var sliceAngle = (item.value / total) * 2 * Math.PI;
      var endAngle = startAngle + sliceAngle;

      var x1 = cx + radius * Math.cos(startAngle);
      var y1 = cy + radius * Math.sin(startAngle);
      var x2 = cx + radius * Math.cos(endAngle);
      var y2 = cy + radius * Math.sin(endAngle);

      var ix1 = cx + innerRadius * Math.cos(endAngle);
      var iy1 = cy + innerRadius * Math.sin(endAngle);
      var ix2 = cx + innerRadius * Math.cos(startAngle);
      var iy2 = cy + innerRadius * Math.sin(startAngle);

      var largeArc = sliceAngle > Math.PI ? 1 : 0;
      var pathData = [
        'M', x1, y1,
        'A', radius, radius, 0, largeArc, 1, x2, y2,
        'L', ix1, iy1,
        'A', innerRadius, innerRadius, 0, largeArc, 0, ix2, iy2,
        'Z'
      ].join(' ');

      var path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('d', pathData);
      path.setAttribute('fill', item.color || pal.cyan);
      path.setAttribute('stroke', pal.surface);
      path.setAttribute('stroke-width', '2');
      path.style.transition = 'opacity 0.2s, stroke-width 0.2s';
      path.style.cursor = 'pointer';

      path.addEventListener('mouseenter', function() {
        path.setAttribute('stroke-width', '3');
        path.style.opacity = '0.88';
      });
      path.addEventListener('mouseleave', function() {
        path.setAttribute('stroke-width', '2');
        path.style.opacity = '1';
      });

      var title = document.createElementNS('http://www.w3.org/2000/svg', 'title');
      var pct = Math.round((item.value / total) * 100);
      title.textContent = item.label + ': ' + item.value + ' (' + pct + '%)';
      path.appendChild(title);
      svg.appendChild(path);

      startAngle = endAngle;
    });

    // Center total metrics
    var textGroup = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    var totalText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    totalText.setAttribute('x', cx);
    totalText.setAttribute('y', cy + 4);
    totalText.setAttribute('text-anchor', 'middle');
    totalText.setAttribute('font-family', 'Ubuntu, sans-serif');
    totalText.setAttribute('font-size', '20');
    totalText.setAttribute('font-weight', '700');
    totalText.setAttribute('fill', pal.text);
    totalText.textContent = total;
    textGroup.appendChild(totalText);

    var labelSub = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    labelSub.setAttribute('x', cx);
    labelSub.setAttribute('y', cy + 18);
    labelSub.setAttribute('text-anchor', 'middle');
    labelSub.setAttribute('font-family', 'Ubuntu, sans-serif');
    labelSub.setAttribute('font-size', '11');
    labelSub.setAttribute('font-weight', '500');
    labelSub.setAttribute('fill', pal.muted);
    labelSub.textContent = options.centerLabel || 'Total';
    textGroup.appendChild(labelSub);
    svg.appendChild(textGroup);

    // Legend on right with ample spacing and no text truncation
    if (hasLegend) {
      var lx = cx + radius + 22;
      var ly = Math.max(16, (height - data.filter(function(i){ return i.value > 0 || options.showZero; }).length * 24) / 2);

      data.forEach(function(item) {
        if (item.value === 0 && !options.showZero) return;
        
        // Color dot
        var dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        dot.setAttribute('cx', lx + 5);
        dot.setAttribute('cy', ly + 5);
        dot.setAttribute('r', '4.5');
        dot.setAttribute('fill', item.color || pal.cyan);
        svg.appendChild(dot);

        // Category label
        var lbl = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        lbl.setAttribute('x', lx + 16);
        lbl.setAttribute('y', ly + 9);
        lbl.setAttribute('font-family', 'Ubuntu, sans-serif');
        lbl.setAttribute('font-size', '12');
        lbl.setAttribute('font-weight', '500');
        lbl.setAttribute('fill', pal.text);
        lbl.textContent = item.label;
        svg.appendChild(lbl);

        // Value & Percentage
        var val = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        val.setAttribute('x', lx + 16);
        val.setAttribute('y', ly + 22);
        val.setAttribute('font-family', 'JetBrains Mono, monospace');
        val.setAttribute('font-size', '10.5');
        val.setAttribute('fill', pal.muted);
        var itemPct = Math.round((item.value / total) * 100);
        val.textContent = item.value + ' (' + itemPct + '%)';
        svg.appendChild(val);

        ly += 28;
      });
    }
  }

  function renderBar(containerId, data, options) {
    var container = document.getElementById(containerId);
    if (!container) return;
    options = options || {};
    chartRegistry[containerId] = { type: 'bar', data: data, options: options };

    var pal = getPalette();
    var width = options.width || 480;
    var height = options.height || 220;

    if (!data || data.length === 0) {
      container.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:' + height + 'px;color:' + pal.muted + ';font-family:Ubuntu,sans-serif;font-size:0.85rem;">No data available</div>';
      return;
    }

    var maxVal = 0;
    data.forEach(function(d) { if (d.value > maxVal) maxVal = d.value; });
    if (maxVal === 0) maxVal = 1;

    var svg = createSvg(container, width, height);

    if (options.horizontal) {
      // Horizontal Bars
      var padLeft = options.padLeft || 140;
      var padRight = 55;
      var padTop = 14;
      var padBottom = 16;
      var plotW = width - padLeft - padRight;
      var plotH = height - padTop - padBottom;
      var rowH = plotH / data.length;

      data.forEach(function(item, idx) {
        var y = padTop + idx * rowH;
        var barW = Math.max((item.value / maxVal) * plotW, 4);

        // Category Label
        var lbl = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        lbl.setAttribute('x', padLeft - 10);
        lbl.setAttribute('y', y + rowH / 2 + 4);
        lbl.setAttribute('text-anchor', 'end');
        lbl.setAttribute('font-family', 'Ubuntu, sans-serif');
        lbl.setAttribute('font-size', '11.5');
        lbl.setAttribute('font-weight', '500');
        lbl.setAttribute('fill', pal.text);
        
        var maxChars = 20;
        var labelText = item.label || '';
        lbl.textContent = labelText.length > maxChars ? labelText.substring(0, maxChars - 2) + '…' : labelText;
        
        var title = document.createElementNS('http://www.w3.org/2000/svg', 'title');
        title.textContent = labelText + ': ' + (item.displayValue !== undefined ? item.displayValue : item.value);
        lbl.appendChild(title);
        svg.appendChild(lbl);

        // Background track bar (SaaS progress style)
        var track = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        track.setAttribute('x', padLeft);
        track.setAttribute('y', y + (rowH - 12) / 2);
        track.setAttribute('width', plotW);
        track.setAttribute('height', Math.max(rowH - 12, 6));
        track.setAttribute('fill', pal.surfaceSecondary);
        track.setAttribute('rx', '3');
        svg.appendChild(track);

        // Filled value bar
        var rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        rect.setAttribute('x', padLeft);
        rect.setAttribute('y', y + (rowH - 12) / 2);
        rect.setAttribute('width', barW);
        rect.setAttribute('height', Math.max(rowH - 12, 6));
        rect.setAttribute('fill', item.color || pal.cyan);
        rect.setAttribute('rx', '3');
        rect.style.cursor = 'pointer';
        rect.style.transition = 'opacity 0.2s';
        
        rect.addEventListener('mouseenter', function() { rect.style.opacity = '0.85'; });
        rect.addEventListener('mouseleave', function() { rect.style.opacity = '1'; });

        var barTitle = document.createElementNS('http://www.w3.org/2000/svg', 'title');
        barTitle.textContent = labelText + ': ' + (item.displayValue !== undefined ? item.displayValue : item.value);
        rect.appendChild(barTitle);
        svg.appendChild(rect);

        // Value text
        var valText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        valText.setAttribute('x', padLeft + barW + 8);
        valText.setAttribute('y', y + rowH / 2 + 4);
        valText.setAttribute('font-family', 'JetBrains Mono, monospace');
        valText.setAttribute('font-size', '11');
        valText.setAttribute('font-weight', '600');
        valText.setAttribute('fill', pal.text);
        valText.textContent = item.displayValue !== undefined ? item.displayValue : item.value;
        svg.appendChild(valText);
      });

    } else {
      // Vertical Bars
      var padLeft = 45;
      var padRight = 20;
      var padTop = 22;
      var padBottom = 38;
      var plotW = width - padLeft - padRight;
      var plotH = height - padTop - padBottom;
      var colW = plotW / data.length;

      // Bottom baseline axis
      var axis = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      axis.setAttribute('x1', padLeft);
      axis.setAttribute('y1', padTop + plotH);
      axis.setAttribute('x2', width - padRight);
      axis.setAttribute('y2', padTop + plotH);
      axis.setAttribute('stroke', pal.border);
      axis.setAttribute('stroke-width', '1');
      svg.appendChild(axis);

      data.forEach(function(item, idx) {
        var x = padLeft + idx * colW;
        var barW = Math.max(colW - 16, 8);
        var barH = Math.max((item.value / maxVal) * plotH, 3);
        var y = padTop + plotH - barH;

        // Background column track
        var track = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        track.setAttribute('x', x + (colW - barW) / 2);
        track.setAttribute('y', padTop);
        track.setAttribute('width', barW);
        track.setAttribute('height', plotH);
        track.setAttribute('fill', pal.surfaceSecondary);
        track.setAttribute('rx', '3');
        track.style.opacity = '0.5';
        svg.appendChild(track);

        // Filled value bar
        var rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        rect.setAttribute('x', x + (colW - barW) / 2);
        rect.setAttribute('y', y);
        rect.setAttribute('width', barW);
        rect.setAttribute('height', barH);
        rect.setAttribute('fill', item.color || pal.cyan);
        rect.setAttribute('rx', '3');
        rect.style.cursor = 'pointer';
        rect.style.transition = 'opacity 0.2s';

        rect.addEventListener('mouseenter', function() { rect.style.opacity = '0.85'; });
        rect.addEventListener('mouseleave', function() { rect.style.opacity = '1'; });

        var barTitle = document.createElementNS('http://www.w3.org/2000/svg', 'title');
        barTitle.textContent = item.label + ': ' + item.value;
        rect.appendChild(barTitle);
        svg.appendChild(rect);

        // Value text on top
        var valText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        valText.setAttribute('x', x + colW / 2);
        valText.setAttribute('y', y - 5);
        valText.setAttribute('text-anchor', 'middle');
        valText.setAttribute('font-family', 'JetBrains Mono, monospace');
        valText.setAttribute('font-size', '11');
        valText.setAttribute('font-weight', '600');
        valText.setAttribute('fill', pal.text);
        valText.textContent = item.value;
        svg.appendChild(valText);

        // Label bottom
        var lbl = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        lbl.setAttribute('x', x + colW / 2);
        lbl.setAttribute('y', height - 12);
        lbl.setAttribute('text-anchor', 'middle');
        lbl.setAttribute('font-family', 'Ubuntu, sans-serif');
        lbl.setAttribute('font-size', '11');
        lbl.setAttribute('fill', pal.muted);
        lbl.textContent = item.label;
        svg.appendChild(lbl);
      });
    }
  }

  function refreshAll() {
    Object.keys(chartRegistry).forEach(function(id) {
      var entry = chartRegistry[id];
      if (entry.type === 'donut') {
        renderDonut(id, entry.data, entry.options);
      } else if (entry.type === 'bar') {
        renderBar(id, entry.data, entry.options);
      }
    });
  }

  // Automatic observer for theme change
  if (typeof MutationObserver !== 'undefined') {
    var observer = new MutationObserver(function(mutations) {
      mutations.forEach(function(m) {
        if (m.type === 'attributes' && m.attributeName === 'data-theme') {
          refreshAll();
        }
      });
    });
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  }

  // Live getter for PALETTE maintaining backward compatibility
  var paletteProxy = {};
  Object.keys(THEME_LIGHT).forEach(function(key) {
    Object.defineProperty(paletteProxy, key, {
      get: function() { return getPalette()[key]; },
      enumerable: true
    });
  });

  return {
    PALETTE: paletteProxy,
    renderDonut: renderDonut,
    renderBar: renderBar,
    refreshAll: refreshAll,
    getPalette: getPalette
  };
})();

// Backward compatibility alias
window.VeytrixCharts = window.CyberSightCharts;
