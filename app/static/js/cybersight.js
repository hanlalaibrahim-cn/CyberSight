/**
 * CyberSight — Enterprise Client-Side Core Utilities
 * Modern interaction engine: Command Palette (Ctrl+K), Slide-Over Drawers,
 * Toast Notifications, Sidebar Persistence, and CSRF Attachment.
 */
(function() {
  'use strict';

  var CyberSight = window.CyberSight || {};

  // 1. Attach CSRF token to native fetch calls
  var originalFetch = window.fetch;
  window.fetch = function(url, options) {
    options = options || {};
    var method = (options.method || 'GET').toUpperCase();
    if (['POST', 'PUT', 'PATCH', 'DELETE'].indexOf(method) !== -1) {
      options.headers = options.headers || {};
      if (options.headers instanceof Headers) {
        if (!options.headers.has('X-CSRF-Token') && window.CSRF_TOKEN) {
          options.headers.set('X-CSRF-Token', window.CSRF_TOKEN);
        }
      } else {
        if (!options.headers['X-CSRF-Token'] && window.CSRF_TOKEN) {
          options.headers['X-CSRF-Token'] = window.CSRF_TOKEN;
        }
      }
    }
    return originalFetch(url, options);
  };

  // 2. Toast Notifications
  CyberSight.toast = function(message, type, duration) {
    type = type || 'info';
    duration = duration || 4000;
    var container = document.getElementById('toast-container');
    if (!container) return;

    var toast = document.createElement('div');
    toast.className = 'toast toast-' + type;

    var iconSvg = '';
    if (type === 'success') {
      iconSvg = '<svg width="18" height="18" viewBox="0 0 20 20" fill="#22C55E"><path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clip-rule="evenodd"/></svg>';
    } else if (type === 'error' || type === 'critical') {
      iconSvg = '<svg width="18" height="18" viewBox="0 0 20 20" fill="#EF4444"><path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clip-rule="evenodd"/></svg>';
    } else if (type === 'warning') {
      iconSvg = '<svg width="18" height="18" viewBox="0 0 20 20" fill="#F59E0B"><path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/></svg>';
    } else {
      iconSvg = '<svg width="18" height="18" viewBox="0 0 20 20" fill="#18B6B0"><path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7-4a1 1 0 11-2 0 1 1 0 012 0zM9 9a1 1 0 000 2v3a1 1 0 001 1h1a1 1 0 100-2v-3a1 1 0 00-1-1H9z" clip-rule="evenodd"/></svg>';
    }

    toast.innerHTML = iconSvg + '<div style="flex:1;">' + message + '</div>';
    container.appendChild(toast);

    setTimeout(function() {
      toast.style.transition = 'opacity 0.25s ease, transform 0.25s ease';
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(10px)';
      setTimeout(function() {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
      }, 250);
    }, duration);
  };

  // 3. Slide-Over Detail Drawer
  CyberSight.openDrawer = function(title, contentHtml) {
    var drawer = document.getElementById('global-drawer');
    var titleEl = document.getElementById('drawer-title-el');
    var bodyEl = document.getElementById('drawer-body-el');
    if (!drawer) return;

    if (titleEl) titleEl.textContent = title || 'Details';
    if (bodyEl) {
      if (typeof contentHtml === 'string') {
        bodyEl.innerHTML = contentHtml;
      } else if (contentHtml instanceof HTMLElement) {
        bodyEl.innerHTML = '';
        bodyEl.appendChild(contentHtml);
      }
    }
    drawer.classList.add('active');
    drawer.setAttribute('aria-hidden', 'false');
  };

  CyberSight.closeDrawer = function() {
    var drawer = document.getElementById('global-drawer');
    if (drawer) {
      drawer.classList.remove('active');
      drawer.setAttribute('aria-hidden', 'true');
    }
  };

  // 4. Modal Helpers & Overlay Management
  window.openModal = function(modalId) {
    var modal = document.getElementById(modalId);
    if (modal) {
      modal.classList.add('active');
      document.body.style.overflow = 'hidden';
      if (!modal._hasBackdropListener) {
        modal.addEventListener('click', function(e) {
          if (e.target === modal) {
            window.closeModal(modalId);
          }
        });
        modal._hasBackdropListener = true;
      }
    }
  };

  window.closeModal = function(modalId) {
    var modal = document.getElementById(modalId);
    if (modal) {
      modal.classList.remove('active');
      if (!document.querySelector('.modal-overlay.active')) {
        document.body.style.overflow = '';
      }
    }
  };

  document.addEventListener('keydown', function(e) {
    if (e.key === 'Escape') {
      var activeModal = document.querySelector('.modal-overlay.active');
      if (activeModal && activeModal.id) {
        window.closeModal(activeModal.id);
      }
    }
  });

  // 5. Navigation Catalog for Command Palette (Ctrl+K)
  var NAVIGATION_CATALOG = [
    { title: 'Security Overview', category: 'Overview', url: '/stage3/overview', icon: 'shield' },
    { title: 'Active Directory Inventory', category: 'Asset Intelligence', url: '/stage3/inventory', icon: 'server' },
    { title: 'Attack Graph Explorer', category: 'Asset Intelligence', url: '/stage3/attack_graph', icon: 'share' },
    { title: 'MITRE ATT&CK Matrix', category: 'Asset Intelligence', url: '/attack_matrix', icon: 'grid' },
    { title: 'Attack Path Analysis & Step-Through', category: 'Attack Path Intelligence', url: '/stage3/attack_paths', icon: 'trending-up' },
    { title: 'Risk Prioritization & ROI Ranking', category: 'Attack Path Intelligence', url: '/stage3/prioritization', icon: 'alert-triangle' },
    { title: 'Validation & Exploit Evidence', category: 'Attack Path Intelligence', url: '/stage3/validation', icon: 'check-circle' },
    { title: 'Vulnerability Assessment Posture', category: 'Vulnerability Management', url: '/stage3/vulnerabilities', icon: 'activity' },
    { title: 'Exposure & Port Management (Nmap)', category: 'Vulnerability Management', url: '/stage3/vulnerability_mgmt', icon: 'crosshair' },
    { title: 'Detection Engineering (Sigma, SPL, KQL)', category: 'Security Operations', url: '/stage3/detection_engineering', icon: 'code' },
    { title: 'Remediation Center (What-If Simulation)', category: 'Security Operations', url: '/stage3/remediation_center', icon: 'tool' },
    { title: 'Historical Drift & Snapshot Diffing', category: 'Security Operations', url: '/stage3/historical_analysis', icon: 'clock' },
    { title: 'Investigation Center & Case Management', category: 'Security Operations', url: '/stage3/investigation_center', icon: 'search' },
    { title: 'Evidence Repository', category: 'Security Operations', url: '/stage3/evidence', icon: 'file-text' },
    { title: 'Compliance Dashboard (CIS, NIST CSF, ISO)', category: 'Governance', url: '/stage3/compliance_dashboard', icon: 'award' },
    { title: 'Assessment Reports & Executive Summary', category: 'Governance', url: '/stage3/reports', icon: 'book' },
    { title: 'Platform Settings', category: 'Administration', url: '/settings', icon: 'settings' },
    { title: 'User Profile & Security', category: 'Administration', url: '/profile', icon: 'user' },
    { title: 'User Management (Admin)', category: 'Administration', url: '/admin/users', icon: 'users' }
  ];

  // 6. Command Palette Handler
  function initCommandPalette() {
    var palette = document.getElementById('cmd-palette');
    var input = document.getElementById('cmd-palette-input');
    var resultsEl = document.getElementById('cmd-palette-results');
    var triggerBtn = document.getElementById('btn-cmd-palette');
    var selectedIdx = 0;

    if (!palette || !input || !resultsEl) return;

    function openPalette() {
      palette.classList.add('active');
      palette.setAttribute('aria-hidden', 'false');
      input.value = '';
      selectedIdx = 0;
      renderResults('');
      setTimeout(function() { input.focus(); }, 50);
    }

    function closePalette() {
      palette.classList.remove('active');
      palette.setAttribute('aria-hidden', 'true');
    }

    function renderResults(query) {
      query = (query || '').toLowerCase().trim();
      var filtered = NAVIGATION_CATALOG.filter(function(item) {
        if (!query) return true;
        return item.title.toLowerCase().indexOf(query) !== -1 ||
               item.category.toLowerCase().indexOf(query) !== -1;
      });

      if (filtered.length === 0) {
        resultsEl.innerHTML = '<div style="padding: 24px; text-align: center; color: var(--text-muted); font-size: 0.85rem;">No matching modules or views found for "' + query + '"</div>';
        return;
      }

      var html = '';
      var currentGroup = '';

      filtered.forEach(function(item, idx) {
        if (item.category !== currentGroup) {
          currentGroup = item.category;
          html += '<div class="cmd-group-title">' + currentGroup + '</div>';
        }
        var isSel = (idx === selectedIdx) ? ' selected' : '';
        html += '<a href="' + item.url + '" class="cmd-item' + isSel + '" data-idx="' + idx + '">';
        html += '<svg class="cmd-item-icon" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M7.293 14.707a1 1 0 010-1.414L10.586 10 7.293 6.707a1 1 0 011.414-1.414l4 4a1 1 0 010 1.414l-4 4a1 1 0 01-1.414 0z" clip-rule="evenodd"/></svg>';
        html += '<span class="cmd-item-label">' + item.title + '</span>';
        html += '<span class="cmd-item-category">' + item.category + '</span>';
        html += '</a>';
      });

      resultsEl.innerHTML = html;
    }

    // Trigger button
    if (triggerBtn) {
      triggerBtn.addEventListener('click', openPalette);
    }

    // Keyboard shortcut Ctrl+K / Cmd+K
    document.addEventListener('keydown', function(e) {
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        if (palette.classList.contains('active')) {
          closePalette();
        } else {
          openPalette();
        }
      } else if (e.key === 'Escape') {
        if (palette.classList.contains('active')) {
          closePalette();
        }
        CyberSight.closeDrawer();
      }
    });

    // Close on overlay backdrop click
    palette.addEventListener('click', function(e) {
      if (e.target === palette) {
        closePalette();
      }
    });

    // Real-time filter input
    input.addEventListener('input', function() {
      selectedIdx = 0;
      renderResults(input.value);
    });

    // Arrow navigation
    input.addEventListener('keydown', function(e) {
      var items = resultsEl.querySelectorAll('.cmd-item');
      if (items.length === 0) return;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        selectedIdx = (selectedIdx + 1) % items.length;
        updateSelected(items);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        selectedIdx = (selectedIdx - 1 + items.length) % items.length;
        updateSelected(items);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        if (items[selectedIdx]) {
          items[selectedIdx].click();
        }
      }
    });

    function updateSelected(items) {
      items.forEach(function(item, idx) {
        if (idx === selectedIdx) {
          item.classList.add('selected');
          item.scrollIntoView({ block: 'nearest' });
        } else {
          item.classList.remove('selected');
        }
      });
    }
  }

  // DOM ready initializations
  document.addEventListener('DOMContentLoaded', function() {
    // A. Sidebar Collapse Persistence
    var sidebarToggle = document.getElementById('sidebar-toggle');
    var mobileToggle = document.getElementById('sidebar-mobile-toggle');
    var sidebar = document.getElementById('app-sidebar');

    var isCollapsed = localStorage.getItem('cybersight_sidebar_collapsed') === 'true';
    if (isCollapsed) {
      document.body.classList.add('sidebar-collapsed');
    }

    if (sidebarToggle) {
      sidebarToggle.addEventListener('click', function() {
        document.body.classList.toggle('sidebar-collapsed');
        var nowCollapsed = document.body.classList.contains('sidebar-collapsed');
        localStorage.setItem('cybersight_sidebar_collapsed', nowCollapsed ? 'true' : 'false');
      });
    }

    if (mobileToggle && sidebar) {
      mobileToggle.addEventListener('click', function(e) {
        e.stopPropagation();
        sidebar.classList.toggle('mobile-open');
      });

      document.addEventListener('click', function(e) {
        if (!sidebar.contains(e.target) && !mobileToggle.contains(e.target)) {
          sidebar.classList.remove('mobile-open');
        }
      });
    }

    // B. Detail Drawer Close Events
    var closeDrawerBtn = document.getElementById('btn-close-drawer');
    var globalDrawer = document.getElementById('global-drawer');
    if (closeDrawerBtn) {
      closeDrawerBtn.addEventListener('click', CyberSight.closeDrawer);
    }
    if (globalDrawer) {
      globalDrawer.addEventListener('click', function(e) {
        if (e.target === globalDrawer) {
          CyberSight.closeDrawer();
        }
      });
    }

    // C. Password Toggle
    var toggles = document.querySelectorAll('.pw-toggle');
    toggles.forEach(function(btn) {
      btn.addEventListener('click', function(e) {
        e.preventDefault();
        var targetId = btn.getAttribute('data-target');
        var input = document.getElementById(targetId);
        if (!input) return;
        if (input.type === 'password') {
          input.type = 'text';
          btn.classList.add('active');
        } else {
          input.type = 'password';
          btn.classList.remove('active');
        }
      });
    });

    // D. Notification Bell
    var notifBtn = document.getElementById('btn-notification');
    if (notifBtn) {
      notifBtn.addEventListener('click', function() {
        CyberSight.openDrawer('Active Security Alerts',
          '<div style="display:flex;flex-direction:column;gap:12px;">' +
            '<div class="card" style="margin:0;border-left:3px solid var(--severity-critical);">' +
              '<div style="font-weight:600;color:var(--severity-critical);margin-bottom:4px;">Critical Attack Path Active</div>' +
              '<div style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:8px;">Shortest path to Domain Admin identified via unconstrained delegation.</div>' +
              '<a href="/stage3/attack_paths" class="btn btn-secondary btn-sm" style="align-self:flex-start;">Inspect Attack Path</a>' +
            '</div>' +
            '<div class="card" style="margin:0;border-left:3px solid var(--severity-high);">' +
              '<div style="font-weight:600;color:var(--severity-high);margin-bottom:4px;">Nmap Exposed High-Risk Port</div>' +
              '<div style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:8px;">Port 445 (SMB) & 3389 (RDP) exposed on non-DC endpoints.</div>' +
              '<a href="/stage3/vulnerability_mgmt" class="btn btn-secondary btn-sm" style="align-self:flex-start;">View Exposures</a>' +
            '</div>' +
            '<div class="card" style="margin:0;border-left:3px solid var(--accent-primary);">' +
              '<div style="font-weight:600;color:var(--accent-primary);margin-bottom:4px;">Automated Sigma Rules Available</div>' +
              '<div style="font-size:0.85rem;color:var(--text-secondary);margin-bottom:8px;">New detection rules generated for Kerberoasting & DCSync activity.</div>' +
              '<a href="/stage3/detection_engineering" class="btn btn-secondary btn-sm" style="align-self:flex-start;">Open Detection Studio</a>' +
            '</div>' +
          '</div>'
        );
      });
    }

    // E. Initialize Command Palette
    initCommandPalette();

    // F. Theme Toggle (Light Default / Dark Optional)
    var themeBtn = document.getElementById('btn-theme-toggle');
    if (themeBtn) {
      themeBtn.addEventListener('click', function() {
        var isDark = document.documentElement.getAttribute('data-theme') === 'dark';
        if (isDark) {
          document.documentElement.removeAttribute('data-theme');
          localStorage.setItem('cybersight_theme', 'light');
          CyberSight.toast('Switched to Light Theme (Default)', 'info');
        } else {
          document.documentElement.setAttribute('data-theme', 'dark');
          localStorage.setItem('cybersight_theme', 'dark');
          CyberSight.toast('Switched to Dark Theme (Optional)', 'info');
        }
      });
    }

    // G. Syntax Highlighting for Deep-Slate YAML Panels
    function highlightYaml(raw) {
      function esc(s) {
        return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      }
      var lines = raw.split('\n');
      return lines.map(function(line) {
        if (/^\s*#/.test(line)) {
          return '<span class="syntax-comment">' + esc(line) + '</span>';
        }
        return line.replace(/^(\s*)([a-zA-Z0-9_\-]+)(:)(.*)$/, function(m, indent, key, colon, rest) {
          var restHtml = esc(rest);
          restHtml = restHtml.replace(/\b(\d+)\b/g, '<span class="syntax-num">$1</span>');
          restHtml = restHtml.replace(/(https?:\/\/[^\s]+)/g, '<span class="syntax-string">$1</span>');
          return indent + '<span class="syntax-key">' + esc(key) + '</span><span class="syntax-op">:</span>' + restHtml;
        });
      }).join('\n');
    }

    document.querySelectorAll('.code-content-slate').forEach(function(el) {
      if (!el.getAttribute('data-raw')) {
        el.setAttribute('data-raw', el.textContent);
        el.innerHTML = highlightYaml(el.textContent);
      }
    });
  });

  // Export CyberSight and backward compatibility alias
  window.CyberSight = CyberSight;
  window.Veytrix = CyberSight;

})();
