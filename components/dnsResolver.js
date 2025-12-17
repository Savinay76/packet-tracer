const fs = require("fs");

class DNSResolver {
  constructor(path) {
    this.records = JSON.parse(fs.readFileSync(path));
  }

  resolve(hostname, trace) {
    const visited = new Set();

    while (true) {
      if (!this.records[hostname]) {
        trace.push({
          location: "DNS Resolver",
          action: `NXDOMAIN for ${hostname}`
        });
        return null;
      }

      const record = this.records[hostname];

      if (record.type === "A") {
        trace.push({
          location: "DNS Resolver",
          action: `Resolved ${hostname} to ${record.value}`
        });
        return record.value;
      }

      if (record.type === "CNAME") {
        if (visited.has(hostname)) return null;
        visited.add(hostname);
        hostname = record.value;
      }
    }
  }
}

module.exports = DNSResolver;
