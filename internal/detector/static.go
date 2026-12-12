package detector

import "regexp"

// StaticScript is only for subtrees explicitly designated script-free. Do not
// broaden the executable suffix policy used by ordinary business-tree scans.
var staticScript = regexp.MustCompile(`(?i)\.(php[0-9]*|phtml|phar|pht|jsp|asp|aspx)([./]|$)`)

func StaticScript(relativePath string) bool { return staticScript.MatchString(relativePath) }
