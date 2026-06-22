//
//  ViewController.h
//  CyberAwarenessDashboard
//
//  Created by Berkay Salih Aydın on 29.03.2026.
//

#import <Cocoa/Cocoa.h>

@interface ViewController : NSViewController

@property (strong) IBOutlet NSTextView *outputText;

- (IBAction)readLogClicked:(id)sender;
- (IBAction)analyzeClicked:(id)sender;

@end
