In the browser, a request whose timeout the browser's timer cannot count, such as the
`Duration::MAX` a media download gives to have no total timeout, is sent with no total
deadline instead of stopping the program before it goes.
