import { DomSanitizer } from '@angular/platform-browser';

class Preview {
  constructor(private sanitizer: DomSanitizer) {}

  render(trustedHtml: string) {
    const html = this.sanitizer.bypassSecurityTrustHtml('<b>Reviewed static markup</b>');
    const cleaned = this.sanitizer.sanitize(1, trustedHtml);
    return [html, cleaned];
  }
}

class Lookalike {
  sanitizer = {
    bypassSecurityTrustHtml(value: string) { return value; },
  };

  render(value: string) {
    return this.sanitizer.bypassSecurityTrustHtml(value);
  }
}

class Replaced {
  constructor(private sanitizer: DomSanitizer) {}

  replace(other: DomSanitizer) {
    this.sanitizer = other;
  }

  render(value: string) {
    return this.sanitizer.bypassSecurityTrustHtml(value);
  }
}

class ReassignedInput {
  constructor(private sanitizer: DomSanitizer) {}

  render(value: string) {
    value = '<b>Static</b>';
    return this.sanitizer.bypassSecurityTrustHtml(value);
  }
}
