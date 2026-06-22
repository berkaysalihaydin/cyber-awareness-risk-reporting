//
//  ViewController.mm
//  CyberAwarenessDashboard
//
//  Created by Berkay Salih Aydın on 29.03.2026.
//

#import "ViewController.h"
#import "Analyze.hpp"

@interface ViewController ()

@property (strong) NSTextField *totalRecordsValue;
@property (strong) NSTextField *highRiskValue;
@property (strong) NSTextField *phishingValue;
@property (strong) NSTextField *captivePortalValue;
@property (strong) NSTextField *statusLabel;

@end

@implementation ViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    [self buildDashboardInterface];
}

- (NSString *)projectPath {
    NSString *sourceFilePath = [NSString stringWithUTF8String:__FILE__];
    NSString *sourceDirectory = [sourceFilePath stringByDeletingLastPathComponent];
    BOOL isDirectory = NO;

    if ([[NSFileManager defaultManager] fileExistsAtPath:sourceDirectory isDirectory:&isDirectory] && isDirectory) {
        return sourceDirectory;
    }

    return [[NSBundle mainBundle] resourcePath];
}

- (NSString *)phishingLogPath {
    NSString *path = [[self projectPath] stringByAppendingPathComponent:@"access.log"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
        return path;
    }
    return [[NSBundle mainBundle] pathForResource:@"access" ofType:@"log"] ?: path;
}

- (NSString *)captivePortalLogPath {
    NSString *path = [[self projectPath] stringByAppendingPathComponent:@"captivePortalLog.txt"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
        return path;
    }
    return [[NSBundle mainBundle] pathForResource:@"captivePortalLog" ofType:@"txt"] ?: path;
}

- (NSString *)reportPath {
    NSString *projectReportPath = [[self projectPath] stringByAppendingPathComponent:@"rapor.txt"];
    NSString *projectDirectory = [projectReportPath stringByDeletingLastPathComponent];

    if ([[NSFileManager defaultManager] isWritableFileAtPath:projectDirectory]) {
        return projectReportPath;
    }

    NSURL *documentsURL = [[[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject];
    return [[documentsURL path] stringByAppendingPathComponent:@"rapor.txt"];
}

- (void)buildDashboardInterface {
    for (NSView *subview in [self.view.subviews copy]) {
        [subview removeFromSuperview];
    }

    self.view.wantsLayer = YES;
    self.view.layer.backgroundColor = [NSColor colorWithCalibratedWhite:0.04 alpha:1.0].CGColor;

    NSImageView *backgroundView = [[NSImageView alloc] initWithFrame:NSZeroRect];
    backgroundView.translatesAutoresizingMaskIntoConstraints = NO;
    backgroundView.image = [NSImage imageNamed:@"SecurityDashboardBackground"];
    backgroundView.imageScaling = NSImageScaleAxesIndependently;
    backgroundView.alphaValue = 0.42;
    [self.view addSubview:backgroundView];

    NSVisualEffectView *overlayView = [[NSVisualEffectView alloc] initWithFrame:NSZeroRect];
    overlayView.translatesAutoresizingMaskIntoConstraints = NO;
    overlayView.material = NSVisualEffectMaterialHUDWindow;
    overlayView.blendingMode = NSVisualEffectBlendingModeWithinWindow;
    overlayView.state = NSVisualEffectStateActive;
    [self.view addSubview:overlayView];

    NSTextField *titleLabel = [self labelWithText:@"Cyber Awareness Risk Analysis Center"
                                         fontSize:32
                                           weight:NSFontWeightBold
                                            color:[NSColor whiteColor]];
    NSTextField *subtitleLabel = [self labelWithText:@"Phishing ve captive portal senaryolarindan gelen davranis sinyallerini kurumsal risk skoruna donusturur."
                                            fontSize:15
                                              weight:NSFontWeightRegular
                                               color:[NSColor colorWithCalibratedWhite:0.86 alpha:1.0]];

    self.statusLabel = [self labelWithText:@"Hazir. Loglari okuyabilir veya dogrudan risk analizini baslatabilirsin."
                                  fontSize:14
                                    weight:NSFontWeightMedium
                                     color:[NSColor colorWithCalibratedRed:0.62 green:0.88 blue:0.95 alpha:1.0]];

    [overlayView addSubview:titleLabel];
    [overlayView addSubview:subtitleLabel];
    [overlayView addSubview:self.statusLabel];

    NSButton *readButton = [self actionButtonWithTitle:@"Loglari Oku" action:@selector(readLogClicked:)];
    NSButton *analyzeButton = [self actionButtonWithTitle:@"Risk Analizi Yap" action:@selector(analyzeClicked:)];
    [overlayView addSubview:readButton];
    [overlayView addSubview:analyzeButton];

    NSView *totalCard = [self metricCardWithTitle:@"Analiz Edilen IP" value:@"-" accent:[NSColor colorWithCalibratedRed:0.45 green:0.78 blue:0.95 alpha:1.0] valueLabel:&_totalRecordsValue];
    NSView *riskCard = [self metricCardWithTitle:@"Yuksek Riskli IP" value:@"-" accent:[NSColor colorWithCalibratedRed:1.0 green:0.44 blue:0.34 alpha:1.0] valueLabel:&_highRiskValue];
    NSView *phishingCard = [self metricCardWithTitle:@"Phishinge Yakalanan" value:@"-" accent:[NSColor colorWithCalibratedRed:1.0 green:0.73 blue:0.32 alpha:1.0] valueLabel:&_phishingValue];
    NSView *portalCard = [self metricCardWithTitle:@"Portalda Parola Giren" value:@"-" accent:[NSColor colorWithCalibratedRed:0.52 green:0.90 blue:0.72 alpha:1.0] valueLabel:&_captivePortalValue];

    NSStackView *metricStack = [NSStackView stackViewWithViews:@[totalCard, riskCard, phishingCard, portalCard]];
    metricStack.translatesAutoresizingMaskIntoConstraints = NO;
    metricStack.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    metricStack.distribution = NSStackViewDistributionFillEqually;
    metricStack.spacing = 14;
    [overlayView addSubview:metricStack];

    NSScrollView *scrollView = [[NSScrollView alloc] initWithFrame:NSZeroRect];
    scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    scrollView.hasVerticalScroller = YES;
    scrollView.hasHorizontalScroller = NO;
    scrollView.drawsBackground = NO;
    scrollView.wantsLayer = YES;
    scrollView.layer.cornerRadius = 8;
    scrollView.layer.borderWidth = 1;
    scrollView.layer.borderColor = [NSColor colorWithCalibratedWhite:1.0 alpha:0.12].CGColor;
    [overlayView addSubview:scrollView];

    NSTextView *textView = [[NSTextView alloc] initWithFrame:NSZeroRect];
    textView.editable = NO;
    textView.selectable = YES;
    textView.richText = NO;
    textView.font = [NSFont monospacedSystemFontOfSize:14 weight:NSFontWeightRegular];
    textView.textColor = [NSColor colorWithCalibratedWhite:0.93 alpha:1.0];
    textView.backgroundColor = [NSColor colorWithCalibratedWhite:0.02 alpha:0.72];
    textView.textContainerInset = NSMakeSize(16, 16);
    textView.string = @"Analiz raporu burada gorunecek.";
    scrollView.documentView = textView;
    self.outputText = textView;

    [NSLayoutConstraint activateConstraints:@[
        [backgroundView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [backgroundView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [backgroundView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [backgroundView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],

        [overlayView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [overlayView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [overlayView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [overlayView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],

        [titleLabel.leadingAnchor constraintEqualToAnchor:overlayView.leadingAnchor constant:32],
        [titleLabel.topAnchor constraintEqualToAnchor:overlayView.topAnchor constant:28],
        [titleLabel.trailingAnchor constraintLessThanOrEqualToAnchor:readButton.leadingAnchor constant:-20],

        [subtitleLabel.leadingAnchor constraintEqualToAnchor:titleLabel.leadingAnchor],
        [subtitleLabel.topAnchor constraintEqualToAnchor:titleLabel.bottomAnchor constant:6],
        [subtitleLabel.trailingAnchor constraintLessThanOrEqualToAnchor:overlayView.trailingAnchor constant:-32],

        [self.statusLabel.leadingAnchor constraintEqualToAnchor:titleLabel.leadingAnchor],
        [self.statusLabel.topAnchor constraintEqualToAnchor:subtitleLabel.bottomAnchor constant:10],
        [self.statusLabel.trailingAnchor constraintLessThanOrEqualToAnchor:overlayView.trailingAnchor constant:-32],

        [analyzeButton.trailingAnchor constraintEqualToAnchor:overlayView.trailingAnchor constant:-32],
        [analyzeButton.topAnchor constraintEqualToAnchor:overlayView.topAnchor constant:34],
        [analyzeButton.widthAnchor constraintEqualToConstant:168],
        [analyzeButton.heightAnchor constraintEqualToConstant:40],

        [readButton.trailingAnchor constraintEqualToAnchor:analyzeButton.leadingAnchor constant:-12],
        [readButton.topAnchor constraintEqualToAnchor:analyzeButton.topAnchor],
        [readButton.widthAnchor constraintEqualToConstant:132],
        [readButton.heightAnchor constraintEqualToAnchor:analyzeButton.heightAnchor],

        [metricStack.leadingAnchor constraintEqualToAnchor:overlayView.leadingAnchor constant:32],
        [metricStack.trailingAnchor constraintEqualToAnchor:overlayView.trailingAnchor constant:-32],
        [metricStack.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:22],
        [metricStack.heightAnchor constraintEqualToConstant:108],

        [scrollView.leadingAnchor constraintEqualToAnchor:overlayView.leadingAnchor constant:32],
        [scrollView.trailingAnchor constraintEqualToAnchor:overlayView.trailingAnchor constant:-32],
        [scrollView.topAnchor constraintEqualToAnchor:metricStack.bottomAnchor constant:22],
        [scrollView.bottomAnchor constraintEqualToAnchor:overlayView.bottomAnchor constant:-28]
    ]];
}

- (NSTextField *)labelWithText:(NSString *)text fontSize:(CGFloat)fontSize weight:(NSFontWeight)weight color:(NSColor *)color {
    NSTextField *label = [NSTextField labelWithString:text];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.font = [NSFont systemFontOfSize:fontSize weight:weight];
    label.textColor = color;
    label.lineBreakMode = NSLineBreakByWordWrapping;
    label.maximumNumberOfLines = 2;
    return label;
}

- (NSButton *)actionButtonWithTitle:(NSString *)title action:(SEL)action {
    NSButton *button = [NSButton buttonWithTitle:title target:self action:action];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    button.bezelStyle = NSBezelStyleTexturedRounded;
    button.font = [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold];
    return button;
}

- (NSView *)metricCardWithTitle:(NSString *)title value:(NSString *)value accent:(NSColor *)accent valueLabel:(NSTextField * __strong *)valueLabel {
    NSView *card = [[NSView alloc] initWithFrame:NSZeroRect];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.wantsLayer = YES;
    card.layer.cornerRadius = 8;
    card.layer.backgroundColor = [NSColor colorWithCalibratedWhite:0.02 alpha:0.72].CGColor;
    card.layer.borderWidth = 1;
    card.layer.borderColor = [accent colorWithAlphaComponent:0.38].CGColor;

    NSTextField *titleLabel = [self labelWithText:title fontSize:14 weight:NSFontWeightMedium color:[NSColor colorWithCalibratedWhite:0.76 alpha:1.0]];
    NSTextField *mainValue = [self labelWithText:value fontSize:36 weight:NSFontWeightBold color:accent];
    NSTextField *captionLabel = [self labelWithText:@"cihaz/kullanici metrigi" fontSize:12 weight:NSFontWeightRegular color:[NSColor colorWithCalibratedWhite:0.56 alpha:1.0]];

    [card addSubview:titleLabel];
    [card addSubview:mainValue];
    [card addSubview:captionLabel];
    *valueLabel = mainValue;

    [NSLayoutConstraint activateConstraints:@[
        [titleLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [titleLabel.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],
        [titleLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],

        [mainValue.leadingAnchor constraintEqualToAnchor:titleLabel.leadingAnchor],
        [mainValue.topAnchor constraintEqualToAnchor:titleLabel.bottomAnchor constant:7],

        [captionLabel.leadingAnchor constraintEqualToAnchor:titleLabel.leadingAnchor],
        [captionLabel.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-12],
        [captionLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16]
    ]];

    return card;
}

- (NSString *)metricValueFromReport:(NSString *)report label:(NSString *)label {
    NSRange labelRange = [report rangeOfString:label];
    if (labelRange.location == NSNotFound) {
        return @"-";
    }

    NSUInteger lineStart = labelRange.location + labelRange.length;
    NSRange lineRange = [report rangeOfString:@"\n" options:0 range:NSMakeRange(lineStart, report.length - lineStart)];
    NSUInteger lineEnd = lineRange.location == NSNotFound ? report.length : lineRange.location;
    NSString *lineTail = [report substringWithRange:NSMakeRange(lineStart, lineEnd - lineStart)];
    NSRange colonRange = [lineTail rangeOfString:@":"];
    if (colonRange.location == NSNotFound) {
        return [lineTail stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }

    NSString *value = [lineTail substringFromIndex:colonRange.location + 1];
    return [value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

- (NSString *)metricNumberFromReport:(NSString *)report label:(NSString *)label {
    NSString *value = [self metricValueFromReport:report label:label];
    NSArray<NSString *> *parts = [value componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    for (NSString *part in parts) {
        if (part.length > 0) {
            return part;
        }
    }
    return @"-";
}

- (void)updateMetricsFromReport:(NSString *)report {
    self.totalRecordsValue.stringValue = [self metricNumberFromReport:report label:@"Analiz Edilen Cihaz/IP"];
    self.highRiskValue.stringValue = [self metricNumberFromReport:report label:@"Yuksek Riskli Cihaz/IP"];
    self.phishingValue.stringValue = [self metricNumberFromReport:report label:@"Phishing Egitimi"];
    self.captivePortalValue.stringValue = [self metricNumberFromReport:report label:@"Wi-Fi Farkindaligi"];
}

- (IBAction)readLogClicked:(id)sender {
    NSString *logPath = [self phishingLogPath];
    NSString *captivePortalPath = [self captivePortalLogPath];

    NSError *error = nil;
    NSString *content = [NSString stringWithContentsOfFile:logPath
                                                  encoding:NSUTF8StringEncoding
                                                     error:&error];
    NSError *captiveError = nil;
    NSString *captiveContent = [NSString stringWithContentsOfFile:captivePortalPath
                                                         encoding:NSUTF8StringEncoding
                                                            error:&captiveError];

    if ((error || content == nil) && (captiveError || captiveContent == nil)) {
        self.outputText.string = [NSString stringWithFormat:@"Log okunamadi.\n%@", error.localizedDescription ?: @"Bilinmeyen hata"];
        self.statusLabel.stringValue = @"Log dosyalari okunamadi. Dosya yollarini kontrol et.";
        return;
    }

    NSMutableString *combinedContent = [NSMutableString string];
    [combinedContent appendString:@"=== PHISHING LOG ===\n"];
    [combinedContent appendString:content ?: @"Phishing log okunamadi.\n"];
    [combinedContent appendString:@"\n\n=== CAPTIVE PORTAL LOG ===\n"];
    [combinedContent appendString:captiveContent ?: @"Captive portal log okunamadi.\n"];

    self.outputText.string = combinedContent;
    self.statusLabel.stringValue = @"Loglar yuklendi. Analiz baslatildiginda risk skorlari ve aksiyon onerileri uretilecek.";
}

- (IBAction)analyzeClicked:(id)sender {
    NSString *logPath = [self phishingLogPath];
    NSString *captivePortalPath = [self captivePortalLogPath];
    NSString *reportPath = [self reportPath];

    Analyze analyzer;

    std::string result = analyzer.analyzeFiles([logPath UTF8String], [captivePortalPath UTF8String]);

    bool saved = analyzer.saveReport(
        result,
        [reportPath UTF8String]
    );

    NSString *nsResult = [NSString stringWithUTF8String:result.c_str()];

    if (saved) {
        self.outputText.string = [NSString stringWithFormat:@"Rapor kaydedildi.\n\n%@", nsResult];
        self.statusLabel.stringValue = @"Analiz tamamlandi. Rapor kaydedildi ve metrikler guncellendi.";
    } else {
        self.outputText.string = [NSString stringWithFormat:@"Rapor kaydedilemedi.\n\n%@", nsResult];
        self.statusLabel.stringValue = @"Analiz tamamlandi fakat rapor dosyaya kaydedilemedi.";
    }

    [self updateMetricsFromReport:nsResult];
    
}

@end
