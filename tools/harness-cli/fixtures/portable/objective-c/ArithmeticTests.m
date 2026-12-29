#import <XCTest/XCTest.h>

@interface ArithmeticTests : XCTestCase
@end

@implementation ArithmeticTests
- (void)testSum
{
    XCTAssertEqual(2 + 3, 5);
}
@end
