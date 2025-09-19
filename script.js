// Apache Log Analyzer - Main JavaScript File

class ApacheLogAnalyzer {
    constructor() {
        this.logFiles = [];
        this.currentLogData = [];
        this.filteredData = [];
        this.visibleColumns = new Set();
        this.filters = {};
        this.currentSort = { column: null, direction: 'asc' };
        this.pageSize = 100;
        this.currentPage = 1;
        
        // Apache log format patterns
        this.logPatterns = {
            // Common Log Format (CLF)
            clf: /^(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+)\s?(\S+)?\s?(\S+)?" (\d{3}|-) (\d+|-)$/,
            // Combined Log Format
            combined: /^(\S+) (\S+) (\S+) \[([\w:/]+\s[+\-]\d{4})\] "(\S+)\s?(\S+)?\s?(\S+)?" (\d{3}|-) (\d+|-) "([^"]*)" "([^"]*)"$/
        };
        
        this.columnNames = [
            'ip', 'identity', 'user', 'datetime', 'method', 'path', 'protocol', 
            'status', 'size', 'referer', 'userAgent'
        ];
        
        this.init();
    }
    
    init() {
        this.setupEventListeners();
        this.setupTheme();
        this.scanLogFiles();
        this.initializeColumnToggles();
    }
    
    setupEventListeners() {
        // Theme toggle
        document.getElementById('themeToggle').addEventListener('click', () => {
            this.toggleTheme();
        });
        
        // File selection
        document.getElementById('logFileSelect').addEventListener('change', (e) => {
            this.loadLogFile(e.target.value);
        });
        
        // Refresh files
        document.getElementById('refreshFiles').addEventListener('click', () => {
            this.scanLogFiles();
        });
        
        // Clear filters
        document.getElementById('clearFilters').addEventListener('click', () => {
            this.clearAllFilters();
        });
        
        // Save filters
        document.getElementById('saveFilters').addEventListener('click', () => {
            this.saveFilters();
        });
    }
    
    setupTheme() {
        const savedTheme = localStorage.getItem('theme') || 'light';
        document.body.setAttribute('data-theme', savedTheme);
        this.updateThemeToggle(savedTheme);
    }
    
    toggleTheme() {
        const currentTheme = document.body.getAttribute('data-theme');
        const newTheme = currentTheme === 'light' ? 'dark' : 'light';
        
        document.body.setAttribute('data-theme', newTheme);
        localStorage.setItem('theme', newTheme);
        this.updateThemeToggle(newTheme);
    }
    
    updateThemeToggle(theme) {
        const toggle = document.getElementById('themeToggle');
        toggle.textContent = theme === 'light' ? '🌙' : '☀️';
        toggle.title = theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode';
    }
    
    async scanLogFiles() {
        this.showLoading('Scanning for log files...');
        
        try {
            // Load the manifest file that lists all available log files
            const response = await fetch('storage/manifest.json');
            if (!response.ok) {
                throw new Error('Failed to load file manifest');
            }
            
            const manifest = await response.json();
            this.logFiles = manifest.files || [];
            
            this.updateFileSelect();
            this.hideLoading();
        } catch (error) {
            console.error('Error scanning files:', error);
            this.hideLoading();
            this.showError('Failed to scan log files: ' + error.message);
        }
    }
    
    updateFileSelect() {
        const select = document.getElementById('logFileSelect');
        select.innerHTML = '<option value="">Select a log file...</option>';
        
        this.logFiles.forEach(file => {
            const option = document.createElement('option');
            option.value = file;
            option.textContent = file;
            select.appendChild(option);
        });
    }
    
    async loadLogFile(filePath) {
        if (!filePath) return;
        
        this.showLoading(`Loading ${filePath}...`);
        
        try {
            // Load the actual log file from the server
            const response = await fetch(filePath);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            
            const logContent = await response.text();
            const parsedData = this.parseLogFile(logContent);
            
            this.currentLogData = parsedData;
            this.filteredData = [...parsedData];
            
            this.updateFileInfo(filePath, parsedData.length);
            this.setupFilters();
            this.renderTable();
            this.hideLoading();
        } catch (error) {
            console.error('Error loading file:', error);
            this.hideLoading();
            this.showError(`Failed to load ${filePath}: ${error.message}`);
        }
    }
    
    
    parseLogFile(logContent) {
        const lines = logContent.split('\n').filter(line => line.trim() !== '');
        const parsedEntries = [];
        
        for (const line of lines) {
            // Try combined format first, then CLF
            let entry = this.parseLogLine(line, 'combined');
            if (!entry) {
                entry = this.parseLogLine(line, 'clf');
            }
            
            if (entry) {
                parsedEntries.push(entry);
            } else {
                console.warn('Could not parse log line:', line);
            }
        }
        
        return parsedEntries.sort((a, b) => b.datetime - a.datetime);
    }
    
    parseLogLine(line, format = 'combined') {
        const pattern = this.logPatterns[format] || this.logPatterns.combined;
        const match = line.match(pattern);
        
        if (!match) return null;
        
        const entry = {
            ip: match[1],
            identity: match[2] || '-',
            user: match[3] || '-',
            datetime: this.parseApacheDateTime(match[4]),
            method: match[5] || '-',
            path: match[6] || '-',
            protocol: match[7] || '-',
            status: parseInt(match[8]) || 0,
            size: match[9] === '-' ? 0 : parseInt(match[9]) || 0
        };
        
        if (format === 'combined' && match.length > 11) {
            entry.referer = match[10] || '-';
            entry.userAgent = match[11] || '-';
        } else {
            entry.referer = '-';
            entry.userAgent = '-';
        }
        
        return entry;
    }
    
    parseApacheDateTime(dateStr) {
        // Convert Apache log date format [19/Sep/2025:10:23:45 +0000] to ISO format
        const match = dateStr.match(/(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})/);
        if (!match) return new Date(dateStr);
        
        const months = {
            Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
            Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12'
        };
        
        const [, day, month, year, hour, min, sec, offset] = match;
        const isoString = `${year}-${months[month]}-${day}T${hour}:${min}:${sec}${offset.slice(0,3)}:${offset.slice(3)}`;
        return new Date(isoString);
    }
    
    initializeColumnToggles() {
        const container = document.getElementById('columnToggles');
        container.innerHTML = '';
        
        this.columnNames.forEach(column => {
            const toggle = document.createElement('div');
            toggle.className = 'column-toggle';
            
            const checkbox = document.createElement('input');
            checkbox.type = 'checkbox';
            checkbox.id = `toggle-${column}`;
            checkbox.checked = true;
            checkbox.addEventListener('change', () => this.toggleColumn(column, checkbox.checked));
            
            const label = document.createElement('label');
            label.htmlFor = `toggle-${column}`;
            label.textContent = this.formatColumnName(column);
            
            toggle.appendChild(checkbox);
            toggle.appendChild(label);
            container.appendChild(toggle);
            
            this.visibleColumns.add(column);
        });
    }
    
    setupFilters() {
        const container = document.getElementById('filterGrid');
        container.innerHTML = '';
        
        this.visibleColumns.forEach(column => {
            const filterItem = document.createElement('div');
            filterItem.className = 'filter-item';
            
            const label = document.createElement('label');
            label.textContent = this.formatColumnName(column);
            
            const input = document.createElement('input');
            input.type = 'text';
            input.placeholder = `Filter by ${this.formatColumnName(column).toLowerCase()}...`;
            input.addEventListener('input', (e) => this.applyFilter(column, e.target.value));
            
            filterItem.appendChild(label);
            filterItem.appendChild(input);
            container.appendChild(filterItem);
        });
    }
    
    toggleColumn(column, visible) {
        if (visible) {
            this.visibleColumns.add(column);
        } else {
            this.visibleColumns.delete(column);
        }
        
        this.setupFilters();
        this.renderTable();
    }
    
    applyFilter(column, value) {
        if (value.trim() === '') {
            delete this.filters[column];
        } else {
            this.filters[column] = value.toLowerCase();
        }
        
        this.filterData();
        this.renderTable();
    }
    
    filterData() {
        this.filteredData = this.currentLogData.filter(entry => {
            return Object.entries(this.filters).every(([column, filterValue]) => {
                const entryValue = String(entry[column] || '').toLowerCase();
                return entryValue.includes(filterValue);
            });
        });
        
        this.currentPage = 1; // Reset to first page after filtering
    }
    
    clearAllFilters() {
        this.filters = {};
        this.filteredData = [...this.currentLogData];
        
        // Clear filter inputs
        document.querySelectorAll('.filter-item input').forEach(input => {
            input.value = '';
        });
        
        this.renderTable();
    }
    
    renderTable() {
        this.renderTableHeader();
        this.renderTableBody();
        this.updateStats();
    }
    
    renderTableHeader() {
        const thead = document.getElementById('tableHead');
        thead.innerHTML = '';
        
        const row = document.createElement('tr');
        
        Array.from(this.visibleColumns).forEach(column => {
            const th = document.createElement('th');
            th.textContent = this.formatColumnName(column);
            th.addEventListener('click', () => this.sortByColumn(column));
            
            if (this.currentSort.column === column) {
                th.classList.add('sorted');
                th.textContent += this.currentSort.direction === 'asc' ? ' ↑' : ' ↓';
            }
            
            row.appendChild(th);
        });
        
        thead.appendChild(row);
    }
    
    renderTableBody() {
        const tbody = document.getElementById('tableBody');
        tbody.innerHTML = '';
        
        const startIndex = (this.currentPage - 1) * this.pageSize;
        const endIndex = startIndex + this.pageSize;
        const pageData = this.filteredData.slice(startIndex, endIndex);
        
        pageData.forEach(entry => {
            const row = document.createElement('tr');
            
            Array.from(this.visibleColumns).forEach(column => {
                const td = document.createElement('td');
                td.textContent = entry[column] || '-';
                
                // Apply formatting classes
                this.applyColumnFormatting(td, column, entry[column]);
                
                row.appendChild(td);
            });
            
            tbody.appendChild(row);
        });
        
        this.renderPagination();
    }
    
    renderPagination() {
        const paginationContainer = document.getElementById('pagination');
        paginationContainer.innerHTML = '';
        
        if (this.filteredData.length <= this.pageSize) return;
        
        const totalPages = Math.ceil(this.filteredData.length / this.pageSize);
        const currentPage = this.currentPage;
        
        // Previous button
        const prevButton = document.createElement('button');
        prevButton.className = 'btn btn-secondary';
        prevButton.textContent = '← Previous';
        prevButton.disabled = currentPage === 1;
        prevButton.addEventListener('click', () => {
            if (currentPage > 1) {
                this.currentPage--;
                this.renderTable();
            }
        });
        paginationContainer.appendChild(prevButton);
        
        // Page info
        const pageInfo = document.createElement('span');
        pageInfo.className = 'page-info';
        pageInfo.textContent = `Page ${currentPage} of ${totalPages}`;
        paginationContainer.appendChild(pageInfo);
        
        // Next button
        const nextButton = document.createElement('button');
        nextButton.className = 'btn btn-secondary';
        nextButton.textContent = 'Next →';
        nextButton.disabled = currentPage === totalPages;
        nextButton.addEventListener('click', () => {
            if (currentPage < totalPages) {
                this.currentPage++;
                this.renderTable();
            }
        });
        paginationContainer.appendChild(nextButton);
    }
    
    applyColumnFormatting(element, column, value) {
        switch (column) {
            case 'status':
                const status = parseInt(value);
                if (status >= 200 && status < 300) element.className = 'status-2xx';
                else if (status >= 300 && status < 400) element.className = 'status-3xx';
                else if (status >= 400 && status < 500) element.className = 'status-4xx';
                else if (status >= 500) element.className = 'status-5xx';
                break;
            case 'method':
                element.className = `method-${value}`;
                break;
            case 'ip':
                element.className = 'ip-address';
                break;
            case 'datetime':
                element.className = 'datetime';
                break;
            case 'size':
                element.className = 'file-size';
                if (value && value !== '-') {
                    element.textContent = this.formatFileSize(parseInt(value));
                }
                break;
            case 'userAgent':
                element.className = 'user-agent';
                element.title = value; // Show full user agent on hover
                break;
        }
    }
    
    sortByColumn(column) {
        if (this.currentSort.column === column) {
            this.currentSort.direction = this.currentSort.direction === 'asc' ? 'desc' : 'asc';
        } else {
            this.currentSort.column = column;
            this.currentSort.direction = 'asc';
        }
        
        this.filteredData.sort((a, b) => {
            let aVal = a[column];
            let bVal = b[column];
            
            // Handle numeric sorting for status and size
            if (column === 'status' || column === 'size') {
                aVal = parseInt(aVal) || 0;
                bVal = parseInt(bVal) || 0;
            }
            // Handle date sorting (datetime is already a Date object)
            else if (column === 'datetime') {
                aVal = aVal instanceof Date ? aVal : new Date(aVal);
                bVal = bVal instanceof Date ? bVal : new Date(bVal);
            }
            // Handle string sorting
            else {
                aVal = String(aVal).toLowerCase();
                bVal = String(bVal).toLowerCase();
            }
            
            if (aVal < bVal) return this.currentSort.direction === 'asc' ? -1 : 1;
            if (aVal > bVal) return this.currentSort.direction === 'asc' ? 1 : -1;
            return 0;
        });
        
        this.renderTable();
    }
    
    formatColumnName(column) {
        const names = {
            'ip': 'IP Address',
            'identity': 'Identity',
            'user': 'User',
            'datetime': 'Date/Time',
            'method': 'Method',
            'path': 'Path',
            'protocol': 'Protocol',
            'status': 'Status',
            'size': 'Size',
            'referer': 'Referer',
            'userAgent': 'User Agent'
        };
        return names[column] || column;
    }
    
    formatFileSize(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }
    
    updateFileInfo(filePath, entryCount) {
        const fileInfo = document.getElementById('fileInfo');
        fileInfo.textContent = `Loaded ${entryCount} entries from ${filePath}`;
    }
    
    updateStats() {
        document.getElementById('totalEntries').textContent = this.currentLogData.length;
        document.getElementById('filteredEntries').textContent = this.filteredData.length;
    }
    
    saveFilters() {
        const filterData = {
            filters: this.filters,
            visibleColumns: Array.from(this.visibleColumns),
            timestamp: new Date().toISOString()
        };
        
        const filterName = prompt('Enter a name for this filter set:');
        if (filterName) {
            const savedFilters = JSON.parse(localStorage.getItem('savedFilters') || '{}');
            savedFilters[filterName] = filterData;
            localStorage.setItem('savedFilters', JSON.stringify(savedFilters));
            alert(`Filter set "${filterName}" saved successfully!`);
        }
    }
    
    showLoading(message = 'Loading...') {
        const overlay = document.getElementById('loadingOverlay');
        const spinner = overlay.querySelector('.loading-spinner p');
        spinner.textContent = message;
        overlay.classList.add('active');
    }
    
    hideLoading() {
        const overlay = document.getElementById('loadingOverlay');
        overlay.classList.remove('active');
    }
    
    showError(message) {
        alert(`Error: ${message}`);
    }
}

// Initialize the application when the DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    new ApacheLogAnalyzer();
});