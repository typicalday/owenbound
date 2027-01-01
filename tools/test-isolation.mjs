import {
  findNumericBindings, isLocalIdentifier, isNonReferenceIdentifier, isSafeNumericIndex, memberName, ts,
} from './step-boundaries.mjs';

const nodeFlags = new Set(['--disable-warning=ExperimentalWarning', '--experimental-strip-types']);
const forbiddenNames = new Set([
  'Buffer', 'Function', 'Proxy', 'Reflect', 'WebAssembly', '__dirname', '__filename', 'eval',
  'global', 'globalThis', 'module', 'require',
]);
const forbiddenMembers = new Set([
  '__proto__', '_linkedBinding', 'binding', 'constructor', 'createRequire', 'dlopen', 'getBuiltinModule',
  'getOwnPropertyDescriptor', 'getOwnPropertyDescriptors', 'getPrototypeOf', 'loadEnvFile', 'mainModule',
  'mock', 'prototype', 'setPrototypeOf',
]);

const unitGlobals = new Set([
  'AbortController', 'AbortSignal', 'Array', 'Boolean', 'Error', 'Infinity', 'JSON', 'Map', 'Math',
  'NaN', 'Number', 'Object', 'Promise', 'Readonly', 'ReadonlyArray', 'ReadonlyMap', 'ReadonlySet',
  'RegExp', 'Set', 'String', 'undefined', 'unknown',
]);
const unitForbiddenMembers = new Set([
  '__proto__', '_linkedBinding', 'apply', 'arguments', 'bind', 'binding', 'call', 'caller', 'constructor',
  'createRequire', 'dlopen', 'getBuiltinModule', 'getOwnPropertyDescriptor', 'getOwnPropertyDescriptors',
  'getPrototypeOf', 'mainModule', 'mock', 'module', 'prototype', 'setPrototypeOf',
]);
const frameworkCallOnly = new Set(['StepDefinition', 'compileWorkflow', 'defineStep', 'describeWorkflow', 'runWorkflow']);

function imports(checker, module, node, entry, name) {
  if (!ts.isIdentifier(node)) return false;
  const binding = module.bindings.get(node.text);
  return binding?.external === entry && binding.name === name && !binding.typeOnly &&
    checker.getSymbolAtLocation(node)?.declarations?.some((declaration) =>
      ts.isImportSpecifier(declaration) || ts.isImportClause(declaration));
}

function isSpawnOptions(argument) {
  if (!argument) return true;
  if (!ts.isObjectLiteralExpression(argument) || argument.properties.length !== 1) return false;
  const [entry] = argument.properties;
  return ts.isPropertyAssignment(entry) && ts.isIdentifier(entry.name) && entry.name.text === 'encoding' &&
    ts.isStringLiteral(entry.initializer) && entry.initializer.text === 'utf8';
}

export function inspectAcceptance(module, modules, applicationModule) {
  const program = ts.createProgram([module.source.fileName], { noResolve: true, noLib: true, allowJs: true, types: [] });
  const source = program.getSourceFile(module.source.fileName);
  if (!source) {
    module.report(0, 'Could not parse acceptance suite.');
    return;
  }
  const checker = program.getTypeChecker();
  const restrict = (node, message) => module.report(node.getStart(source), message);
  const checkedEntrypoints = new Set();
  const checkedMeta = new Set();
  const executions = module.executedAdapters = new Set();

  function cliEntry(node) {
    if (!ts.isCallExpression(node) || !imports(checker, module, node.expression, 'node:url', 'fileURLToPath') ||
        node.arguments.length !== 1) return undefined;
    const [url] = node.arguments;
    if (!ts.isNewExpression(url) || !ts.isIdentifier(url.expression) || url.expression.text !== 'URL' ||
        checker.getSymbolAtLocation(url.expression) || url.arguments?.length !== 2) return undefined;
    const [path, base] = url.arguments;
    if (!ts.isStringLiteral(path) || !ts.isPropertyAccessExpression(base) || base.name.text !== 'url' ||
        !ts.isMetaProperty(base.expression) || base.expression.keywordToken !== ts.SyntaxKind.ImportKeyword) return undefined;
    const adapter = applicationModule(module.path, path.text, modules);
    if (!modules.get(adapter)?.cliEntry) return undefined;
    return { adapter, meta: base.expression };
  }

  function spawn(call) {
    const [binary, argv, options] = call.arguments;
    if (call.arguments.length < 2 || call.arguments.length > 3 || !ts.isPropertyAccessExpression(binary) ||
        binary.name.text !== 'execPath' || !ts.isIdentifier(binary.expression) || binary.expression.text !== 'process' ||
        checker.getSymbolAtLocation(binary.expression) || !isSpawnOptions(options)) return false;
    if (!ts.isArrayLiteralExpression(argv) || argv.elements.some(ts.isSpreadElement)) return false;
    const cli = argv.elements.find((argument) => !ts.isStringLiteral(argument) || !nodeFlags.has(argument.text));
    const entry = cli && cliEntry(cli);
    if (!entry) return false;
    checkedEntrypoints.add(binary.expression);
    checkedMeta.add(entry.meta);
    executions.add(entry.adapter);
    return true;
  }

  let registersTest = false;
  function findEntrypoints(node) {
    if (ts.isCallExpression(node)) {
      if (imports(checker, module, node.expression, 'node:child_process', 'spawnSync') && !spawn(node)) {
        restrict(node, 'Launch only a literal registered CLI adapter with the approved Node options.');
      }
      if (['default', 'test', 'it'].some((name) =>
        imports(checker, module, node.expression, 'node:test', name))) registersTest = true;
    }
    ts.forEachChild(node, findEntrypoints);
  }
  findEntrypoints(source);
  if (!registersTest) module.report(0, 'Register an acceptance test with node:test.');

  function inspect(node) {
    if (ts.isImportDeclaration(node)) return;
    if (ts.isMetaProperty(node) && !checkedMeta.has(node)) {
      restrict(node, 'Use import.meta.url only to locate an enrolled CLI adapter.');
    }
    if (ts.isIdentifier(node) && !isNonReferenceIdentifier(node)) {
      if (forbiddenNames.has(node.text) || node.text === 'process' && !checkedEntrypoints.has(node)) {
        restrict(node, `Use explicit acceptance dependencies instead of ambient capability ${node.text}.`);
      }
      if (imports(checker, module, node, 'node:child_process', 'spawnSync') &&
          (!ts.isCallExpression(node.parent) || node.parent.expression !== node)) {
        restrict(node, 'Call spawnSync only to launch a registered CLI adapter.');
      }
    }
    const member = memberName(node);
    if (member && (ts.isIdentifier(member) || ts.isStringLiteral(member)) && forbiddenMembers.has(member.text) ||
        ts.isElementAccessExpression(node) &&
        (ts.isStringLiteral(node.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(node.argumentExpression)) &&
        forbiddenMembers.has(node.argumentExpression.text)) {
      restrict(node, 'Use explicit acceptance dependencies without reflective loading.');
    }
    ts.forEachChild(node, inspect);
  }
  inspect(source);
}

function unwrap(node) {
  while (node && (ts.isParenthesizedExpression(node) || ts.isSatisfiesExpression(node) ||
      ts.isAsExpression(node) && ts.isTypeReferenceNode(node.type) &&
      ts.isIdentifier(node.type.typeName) && node.type.typeName.text === 'const')) {
    node = node.expression;
  }
  return node;
}

export function inspectUnit(module, modules, steps) {
  const program = ts.createProgram([module.source.fileName], { noResolve: true, noLib: true, allowJs: true, types: [] });
  const source = program.getSourceFile(module.source.fileName);
  if (!source) {
    module.report(0, 'Could not parse unit source.');
    return;
  }
  const checker = program.getTypeChecker();
  const numericBindings = findNumericBindings(source, checker);
  const ownerStep = steps?.get(module.owner);
  const ownerHandlerName = modules.get(module.owner)?.handler;
  module.callsHandler = false;
  module.registersTest = false;
  module.exportedGraphs = new Set();
  module.exportedGraphFactories = new Set();
  module.pendingGraphChecks = [];

  const symbolOf = (node) => ts.isShorthandPropertyAssignment(node.parent)
    ? checker.getShorthandAssignmentValueSymbol(node.parent)
    : checker.getSymbolAtLocation(node);
  const importedBinding = (node) => {
    if (!node || !ts.isIdentifier(node)) return undefined;
    const declarations = symbolOf(node)?.declarations;
    if (!declarations?.some((entry) => ts.isImportSpecifier(entry) || ts.isImportClause(entry))) return undefined;
    const binding = module.bindings.get(node.text);
    return binding && !binding.typeOnly ? binding : undefined;
  };
  const isFramework = (node, names) => {
    const binding = importedBinding(node);
    return Boolean(binding &&
      (binding.external === '@typicalday/owenbound' || binding.external === '@typicalday/owenbound/step-api') &&
      names.includes(binding.name));
  };
  const isOwnerContract = (node) => {
    const binding = importedBinding(unwrap(node));
    return Boolean(binding && ownerStep && binding.file === ownerStep.contract && binding.name === ownerStep.contractExport);
  };
  const isOwnerHandler = (node) => {
    const binding = importedBinding(unwrap(node));
    return Boolean(binding && binding.file === module.owner && binding.name === ownerHandlerName);
  };
  const isOwnerContractPort = (node, portKind) => {
    node = unwrap(node);
    return Boolean(node && ts.isPropertyAccessExpression(node) && node.name.text === portKind &&
      isOwnerContract(node.expression));
  };
  const isDeclaredArtifact = (node) => {
    node = unwrap(node);
    if (!node) return false;
    if (ts.isIdentifier(node)) {
      const binding = importedBinding(node);
      const target = binding?.file && modules.get(binding.file);
      return Boolean(target?.role === 'declaration' && target.constants?.get(binding.name)?.kind === 'artifact');
    }
    return ts.isPropertyAccessExpression(node) &&
      (isOwnerContractPort(node.expression, 'inputs') || isOwnerContractPort(node.expression, 'outputs'));
  };
  const isPortMap = (node, portKind) => {
    node = unwrap(node);
    if (!node) return false;
    if (isOwnerContractPort(node, portKind)) return true;
    if (!ts.isObjectLiteralExpression(node)) return false;
    const seen = new Set();
    for (const property of node.properties) {
      if (ts.isSpreadAssignment(property)) {
        if (!isOwnerContractPort(property.expression, portKind)) return false;
        continue;
      }
      if (!ts.isPropertyAssignment(property) && !ts.isShorthandPropertyAssignment(property)) return false;
      const { name } = property;
      if ((!ts.isIdentifier(name) && !ts.isStringLiteral(name)) || name.text === '__proto__' || seen.has(name.text)) return false;
      seen.add(name.text);
      const value = ts.isPropertyAssignment(property) ? property.initializer : name;
      if (!isDeclaredArtifact(value)) return false;
    }
    return true;
  };

  function constInitializer(node) {
    if (!node || !ts.isIdentifier(node)) return undefined;
    const declarations = checker.getSymbolAtLocation(node)?.declarations;
    if (declarations?.length !== 1) return undefined;
    const [declaration] = declarations;
    if (!ts.isVariableDeclaration(declaration) || !declaration.initializer ||
        !(declaration.parent.flags & ts.NodeFlags.Const)) return undefined;
    return declaration.initializer;
  }

  function isValidStepDefinition(node, seen = new Set()) {
    node = unwrap(node);
    if (!node || seen.has(node)) return false;
    seen.add(node);
    if (ts.isIdentifier(node)) {
      const init = constInitializer(node);
      return Boolean(init && isValidStepDefinition(init, seen));
    }
    const isDefinition = ts.isNewExpression(node) && isFramework(node.expression, ['StepDefinition']) ||
      ts.isCallExpression(node) && isFramework(node.expression, ['defineStep']);
    if (!isDefinition || node.arguments?.length !== 1) return false;
    const spec = unwrap(node.arguments[0]);
    if (!spec || !ts.isObjectLiteralExpression(spec)) return false;
    const spreads = spec.properties.filter(ts.isSpreadAssignment);
    if (spreads.length === 1 && spec.properties.length === 2) {
      const runProperty = spec.properties.find((property) => !ts.isSpreadAssignment(property));
      if (!runProperty || (!ts.isPropertyAssignment(runProperty) && !ts.isShorthandPropertyAssignment(runProperty))) return false;
      const name = runProperty.name;
      const value = ts.isPropertyAssignment(runProperty) ? runProperty.initializer : name;
      return isOwnerContract(spreads[0].expression) &&
        (ts.isIdentifier(name) || ts.isStringLiteral(name)) && name.text === 'run' &&
        isOwnerHandler(value);
    }
    if (spreads.length === 0 && spec.properties.length === 4) {
      const entries = new Map();
      for (const property of spec.properties) {
        if (!ts.isPropertyAssignment(property) && !ts.isShorthandPropertyAssignment(property)) return false;
        const { name } = property;
        if ((!ts.isIdentifier(name) && !ts.isStringLiteral(name)) || entries.has(name.text)) return false;
        entries.set(name.text, ts.isPropertyAssignment(property) ? property.initializer : name);
      }
      if (!['id', 'inputs', 'outputs', 'run'].every((key) => entries.has(key))) return false;
      const id = unwrap(entries.get('id'));
      const validId = ts.isStringLiteral(id) && id.text === ownerStep?.ownerId ||
        isOwnerContractPort(id, 'id');
      return validId && isPortMap(entries.get('inputs'), 'inputs') &&
        isPortMap(entries.get('outputs'), 'outputs') && isOwnerHandler(entries.get('run'));
    }
    return false;
  }

  function isValidSingleNodeCompile(node) {
    node = unwrap(node);
    if (!node || !ts.isCallExpression(node) || !isFramework(node.expression, ['compileWorkflow']) ||
        node.arguments.length !== 1) return false;
    const spec = unwrap(node.arguments[0]);
    if (!spec || !ts.isObjectLiteralExpression(spec) || spec.properties.length !== 3) return false;
    const entries = new Map();
    for (const property of spec.properties) {
      if (!ts.isPropertyAssignment(property) && !ts.isShorthandPropertyAssignment(property)) return false;
      const { name } = property;
      if ((!ts.isIdentifier(name) && !ts.isStringLiteral(name)) || entries.has(name.text)) return false;
      entries.set(name.text, ts.isPropertyAssignment(property) ? property.initializer : name);
    }
    if (!['inputs', 'steps', 'outputs'].every((key) => entries.has(key))) return false;
    const registrations = unwrap(entries.get('steps'));
    if (!registrations || !ts.isArrayLiteralExpression(registrations) ||
        registrations.elements.length !== 1 || ts.isSpreadElement(registrations.elements[0])) return false;
    return isPortMap(entries.get('inputs'), 'inputs') &&
      isPortMap(entries.get('outputs'), 'outputs') &&
      isValidStepDefinition(registrations.elements[0]);
  }

  const localGraphs = new Set();
  const localGraphFactories = new Set();
  const isExported = (statement) => Boolean(statement.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword));

  function returnsOnlyValidGraph(fn) {
    if (!fn.body) return false;
    if (!ts.isBlock(fn.body)) return isValidSingleNodeCompile(fn.body) ||
      (ts.isIdentifier(unwrap(fn.body)) && localGraphs.has(checker.getSymbolAtLocation(unwrap(fn.body))));
    let returns = 0;
    let valid = true;
    function scan(node) {
      if (ts.isFunctionLike(node)) return;
      if (ts.isReturnStatement(node)) {
        returns += 1;
        const value = unwrap(node.expression);
        if (!value || !(isValidSingleNodeCompile(value) ||
            (ts.isIdentifier(value) && localGraphs.has(checker.getSymbolAtLocation(value))))) {
          valid = false;
        }
        return;
      }
      ts.forEachChild(node, scan);
    }
    scan(fn.body);
    return returns > 0 && valid;
  }

  function collectGraphValues(node) {
    if (ts.isVariableStatement(node) && (node.declarationList.flags & ts.NodeFlags.Const)) {
      const exported = ts.isSourceFile(node.parent) && isExported(node);
      for (const declaration of node.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        const symbol = checker.getSymbolAtLocation(declaration.name);
        if (!symbol) continue;
        const init = unwrap(declaration.initializer);
        if (isValidSingleNodeCompile(init)) {
          localGraphs.add(symbol);
          if (exported) module.exportedGraphs.add(declaration.name.text);
        }
      }
    }
    ts.forEachChild(node, collectGraphValues);
  }
  function collectGraphFactories(node) {
    if (ts.isVariableStatement(node) && (node.declarationList.flags & ts.NodeFlags.Const)) {
      const exported = ts.isSourceFile(node.parent) && isExported(node);
      for (const declaration of node.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        const symbol = checker.getSymbolAtLocation(declaration.name);
        if (!symbol) continue;
        const init = unwrap(declaration.initializer);
        if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && returnsOnlyValidGraph(init)) {
          localGraphFactories.add(symbol);
          if (exported) module.exportedGraphFactories.add(declaration.name.text);
        }
      }
    } else if (ts.isFunctionDeclaration(node) && node.name && returnsOnlyValidGraph(node)) {
      const symbol = checker.getSymbolAtLocation(node.name);
      if (symbol) {
        localGraphFactories.add(symbol);
        if (ts.isSourceFile(node.parent) && isExported(node)) module.exportedGraphFactories.add(node.name.text);
      }
    }
    ts.forEachChild(node, collectGraphFactories);
  }
  collectGraphValues(source);
  collectGraphFactories(source);

  function checkGraphTarget(node, position, executesHandler) {
    const arg = unwrap(node);
    const message = executesHandler
      ? 'Run only a single-node workflow compiled for the owning step in an isolated unit suite.'
      : 'Describe only a single-node workflow compiled for the owning step in an isolated unit suite.';
    if (!arg) {
      module.report(position, message);
      return;
    }
    if (isValidSingleNodeCompile(arg)) {
      if (executesHandler) module.callsHandler = true;
      return;
    }
    if (ts.isIdentifier(arg)) {
      const symbol = checker.getSymbolAtLocation(arg);
      if (symbol && localGraphs.has(symbol)) {
        if (executesHandler) module.callsHandler = true;
        return;
      }
      const binding = importedBinding(arg);
      if (binding?.file && modules.get(binding.file)?.role === 'unit support') {
        module.pendingGraphChecks.push({ file: binding.file, name: binding.name, kind: 'value', position, message, executesHandler });
        return;
      }
    }
    if (ts.isCallExpression(arg) && ts.isIdentifier(arg.expression)) {
      const symbol = checker.getSymbolAtLocation(arg.expression);
      if (symbol && localGraphFactories.has(symbol)) {
        if (executesHandler) module.callsHandler = true;
        return;
      }
      const binding = importedBinding(arg.expression);
      if (binding?.file && modules.get(binding.file)?.role === 'unit support') {
        module.pendingGraphChecks.push({ file: binding.file, name: binding.name, kind: 'factory', position, message, executesHandler });
        return;
      }
    }
    module.report(position, message);
  }

  function visit(node) {
    if (ts.isImportDeclaration(node)) return;
    if (ts.isNewExpression(node) && isFramework(node.expression, ['StepDefinition'])) {
      if (!isValidStepDefinition(node)) {
        module.report(node.getStart(source), 'Register only the owning step handler with its own approved contract in a single-node unit graph.');
      }
    }
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const binding = importedBinding(node.expression);
      if (binding) {
        if (binding.file === module.owner && binding.name === ownerHandlerName) module.callsHandler = true;
        if (binding.external === 'node:test' && ['default', 'test', 'it'].includes(binding.name)) {
          module.registersTest = true;
        }
        if (isFramework(node.expression, ['defineStep']) && !isValidStepDefinition(node)) {
          module.report(node.getStart(source), 'Register only the owning step handler with its own approved contract in a single-node unit graph.');
        }
        if (isFramework(node.expression, ['compileWorkflow']) && !isValidSingleNodeCompile(node)) {
          module.report(node.getStart(source), 'Compile only a single-node workflow containing the owning step handler and its approved contract in an isolated unit suite.');
        }
        if (isFramework(node.expression, ['runWorkflow'])) {
          checkGraphTarget(node.arguments[0], node.getStart(source), true);
        }
        if (isFramework(node.expression, ['describeWorkflow'])) {
          checkGraphTarget(node.arguments[0], node.getStart(source), false);
        }
      }
    }
    if (ts.isComputedPropertyName(node) || ts.isElementAccessExpression(node) &&
        !isSafeNumericIndex(node.argumentExpression, checker, source, numericBindings)) {
      module.report(node.getStart(source), 'Use named properties or safe numeric indices in an isolated unit suite.');
    }
    const member = memberName(node);
    if (member && (ts.isIdentifier(member) || ts.isStringLiteral(member)) && unitForbiddenMembers.has(member.text)) {
      module.report(member.getStart(source), `Member ${member.text} is unavailable in an isolated unit suite.`);
    }
    if (ts.isIdentifier(node) && !isNonReferenceIdentifier(node)) {
      const binding = importedBinding(node);
      if (binding && (binding.external === '@typicalday/owenbound' || binding.external === '@typicalday/owenbound/step-api') &&
          frameworkCallOnly.has(binding.name)) {
        const directCall = binding.name === 'StepDefinition'
          ? ts.isNewExpression(node.parent) && node.parent.expression === node
          : ts.isCallExpression(node.parent) && node.parent.expression === node;
        if (!directCall) {
          module.report(node.getStart(source), `Call ${binding.name} directly in an isolated unit suite.`);
        }
      }
      const local = isLocalIdentifier(checker, source, node);
      const approvedGlobal = unitGlobals.has(node.text) ||
        ts.isTypeReferenceNode(node.parent) && ['const', 'ReturnType', 'Awaited', 'Parameters', 'Record'].includes(node.text);
      if ((!local && !approvedGlobal) || ['eval', 'arguments', 'require'].includes(node.text)) {
        module.report(node.getStart(source), `Use a local test binding instead of ambient name ${node.text}.`);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}
