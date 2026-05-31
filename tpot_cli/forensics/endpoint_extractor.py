#!/usr/bin/env python3
import sys
import re

def extract_endpoints(file_path):
    with open(file_path, 'rb') as f:
        data = f.read().decode(errors='ignore')
    
    # Look for strings starting with / and having alphanumeric chars
    matches = re.findall(r'/[a-zA-Z0-9_/.\-]{3,}', data)
    return sorted(list(set(matches)))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: extract_endpoints.py <file>")
        sys.exit(1)
    
    endpoints = extract_endpoints(sys.argv[1])
    for e in endpoints:
        if len(e) < 50:
            print(e)
