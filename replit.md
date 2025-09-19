# Apache Log Analyzer

## Overview

Apache Log Analyzer is a fully functional client-side web application designed to parse, filter, and analyze Apache web server log files from a 'storage' directory. The application provides an intuitive interface for examining real log data with features including column visibility controls, per-column search filters, pagination, colorful formatting, and day/night theme switching. It supports both Common Log Format (CLF) and Combined Log Format parsing patterns, making it versatile for different Apache log configurations. All log processing happens client-side using vanilla JavaScript with real file loading and parsing capabilities.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Frontend Architecture
- **Pure Vanilla JavaScript**: Single-page application built without frameworks, using ES6 classes for organization
- **Component-Based Structure**: Main `ApacheLogAnalyzer` class handles all application logic and state management
- **Responsive CSS Design**: Uses CSS custom properties for theming with light/dark mode support
- **Client-Side Processing**: All log parsing and analysis happens in the browser using JavaScript regex patterns

### Data Processing
- **Log Format Support**: Handles both Common Log Format (CLF) and Combined Log Format patterns
- **Real-Time Filtering**: Dynamic search and filter system with immediate results
- **Column Management**: Toggleable column visibility for customized data views
- **Pagination System**: Performance optimization for large log files with configurable page sizes

### File Management
- **Static File Storage**: Log files stored in `/storage` directory with organized subdirectory structure
- **Manifest-Based Discovery**: Uses `storage/manifest.json` to track available log files
- **Asynchronous Loading**: Non-blocking file loading and parsing operations

### User Interface Design
- **Theme System**: CSS custom properties enable seamless light/dark mode switching
- **Status Code Visualization**: Color-coded HTTP status codes for quick identification
- **Request Method Highlighting**: Visual differentiation of HTTP methods (GET, POST, etc.)
- **Responsive Layout**: Mobile-friendly design with flexible grid systems

## External Dependencies

### File System Integration
- **Static File Access**: Relies on web server's ability to serve files from `/storage` directory
- **JSON Manifest**: Uses `/storage/manifest.json` for file discovery and organization

### Browser APIs
- **Fetch API**: For loading log files and manifest data
- **Local Storage**: For persisting user preferences like theme settings and filter configurations
- **DOM API**: Extensive use of native DOM manipulation for dynamic content updates

### Log File Formats
- **Apache Common Log Format (CLF)**: Standard Apache logging format support
- **Apache Combined Log Format**: Extended format including referrer and user agent data
- **Custom Log Patterns**: Regex-based parsing system extensible for other log formats