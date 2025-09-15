/** @type {import('eslint').Linter.Config} */
module.exports = {
	root: true,
	env: { es2022: true, node: true },
	parser: "@typescript-eslint/parser",
	parserOptions: {
		ecmaVersion: "latest",
		sourceType: "module"
	},
	plugins: ["@typescript-eslint"],
	extends: [
		"eslint:recommended",
		"plugin:@typescript-eslint/recommended",
		"plugin:@typescript-eslint/stylistic",
		"prettier"
	],
	rules: {
		"no-implicit-globals": "error",
		"no-constant-binary-expression": "error",
		"no-mixed-spaces-and-tabs": "error",
		"no-console": "off"
	},
	ignorePatterns: ["dist/**/*"]
};
