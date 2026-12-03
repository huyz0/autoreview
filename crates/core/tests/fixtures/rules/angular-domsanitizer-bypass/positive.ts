import { DomSanitizer as AngularSanitizer } from '@angular/platform-browser';

class Preview {
  constructor(private readonly sanitizer: AngularSanitizer) {}

  render(userHtml: string, userUrl: string) {
    const html = this.sanitizer.bypassSecurityTrustHtml(`<b>${userHtml}</b>`);
    const style = this.sanitizer.bypassSecurityTrustStyle(userHtml);
    const script = this.sanitizer.bypassSecurityTrustScript(userHtml);
    const resource = this.sanitizer.bypassSecurityTrustResourceUrl(userUrl);
    const url = this.sanitizer.bypassSecurityTrustUrl(userUrl);
    return [html, style, script, resource, url];
  }
}
