// CSV export for leaderboard scores ({ id, name, score }) used by the reporting dashboard.

const DEFAULT_CONFIG = Object.freeze({
  delimiter: ',',
  quote: '"',
  lineSeparator: '\n',
  columns: Object.freeze(['id', 'name', 'score']),
  includeHeader: true,
});

class AbstractEscapingStrategy {
  escape(_value) {
    throw new Error('escape() must be implemented by subclasses');
  }
}

class Rfc4180EscapingStrategy extends AbstractEscapingStrategy {
  constructor(config) {
    super();
    this.config = config;
  }

  needsQuoting(text) {
    return (
      text.includes(this.config.delimiter) ||
      text.includes(this.config.quote) ||
      text.includes('\n') ||
      text.includes('\r')
    );
  }

  escape(value) {
    const text = value === null || value === undefined ? '' : String(value);
    if (!this.needsQuoting(text)) {
      return text;
    }
    const doubled = text.split(this.config.quote).join(this.config.quote + this.config.quote);
    return this.config.quote + doubled + this.config.quote;
  }
}

class EscapingStrategyRegistry {
  constructor() {
    this.strategies = new Map();
  }

  register(name, factory) {
    this.strategies.set(name, factory);
    return this;
  }

  resolve(name, config) {
    const factory = this.strategies.get(name);
    if (!factory) {
      throw new Error(`Unknown escaping strategy: ${name}`);
    }
    return factory(config);
  }
}

class CsvRowBuilder {
  constructor(strategy, config) {
    this.strategy = strategy;
    this.config = config;
    this.cells = [];
  }

  addCell(value) {
    this.cells.push(this.strategy.escape(value));
    return this;
  }

  build() {
    return this.cells.join(this.config.delimiter);
  }
}

class CsvDocumentBuilder {
  constructor(strategy, config) {
    this.strategy = strategy;
    this.config = config;
    this.lines = [];
  }

  addHeader(columns) {
    const row = new CsvRowBuilder(this.strategy, this.config);
    columns.forEach((column) => row.addCell(column));
    this.lines.push(row.build());
    return this;
  }

  addRecord(record, columns) {
    const row = new CsvRowBuilder(this.strategy, this.config);
    columns.forEach((column) => row.addCell(record[column]));
    this.lines.push(row.build());
    return this;
  }

  build() {
    return this.lines.join(this.config.lineSeparator);
  }
}

class CsvExporter {
  constructor(config, strategy) {
    this.config = config;
    this.strategy = strategy;
  }

  export(records) {
    const document = new CsvDocumentBuilder(this.strategy, this.config);
    if (this.config.includeHeader) {
      document.addHeader(this.config.columns);
    }
    for (const record of records ?? []) {
      document.addRecord(record, this.config.columns);
    }
    return document.build();
  }
}

class CsvExporterFactory {
  static create(overrides = {}) {
    const config = { ...DEFAULT_CONFIG, ...overrides };
    const registry = new EscapingStrategyRegistry().register('rfc4180', (c) => new Rfc4180EscapingStrategy(c));
    return new CsvExporter(config, registry.resolve('rfc4180', config));
  }
}

/** Formats [{ id, name, score }] as CSV with an `id,name,score` header. */
export function exportScoresToCsv(records) {
  return CsvExporterFactory.create().export(records);
}
