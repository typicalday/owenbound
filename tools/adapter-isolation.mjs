import { ts } from './step-boundaries.mjs';

const ambient = new Set(['JSON', 'Response', 'URL', 'console', 'process', 'undefined']);
const forbidden = new Set(['__proto__', 'constructor', 'prototype', 'apply', 'bind', 'call', 'caller', 'arguments']);
const transports = new Set(['post', 'get', 'put', 'patch', 'delete']);
const httpMethods = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

function stripped(node) {
  while (node && (ts.isParenthesizedExpression(node) || ts.isAwaitExpression(node) || ts.isSatisfiesExpression(node) ||
      ts.isAsExpression(node) && ts.isTypeReferenceNode(node.type) && node.type.typeName.getText() === 'const')) {
    node = node.expression;
  }
  return node;
}

function literal(node) {
  return ts.isStringLiteral(node) || ts.isNumericLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ||
    [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(node.kind);
}

function simpleProperty(name) {
  return (ts.isIdentifier(name) || ts.isStringLiteral(name)) && !forbidden.has(name.text);
}

function staticData(node) {
  node = stripped(node);
  if (!node) return false;
  if (literal(node)) return true;
  if (ts.isArrayLiteralExpression(node)) return node.elements.every(staticData);
  return ts.isObjectLiteralExpression(node) &&
    node.properties.every((property) => ts.isPropertyAssignment(property) && simpleProperty(property.name) &&
      staticData(property.initializer));
}

export function inspectAdapter(module, modules) {
  const { source, bindings, report } = module;
  const program = ts.createProgram([source.fileName], { noResolve: true, noLib: true, types: [] });
  const parsed = program.getSourceFile(source.fileName);
  if (!parsed) {
    report(0, 'Could not parse adapter source.');
    return;
  }
  const checker = program.getTypeChecker();
  const finding = (node, message) => report(node.getStart(parsed), message);
  const decorators = new Set();
  const appBindings = new Set();
  const workerBindings = new Set();
  const candidateWorkers = new Map();
  const workerHandlers = new Set();
  const workerRequests = new Set();
  const wrappers = new Set();
  const wrapperFns = new Map();
  const candidateWrappers = new Map();
  const mains = new Set();
  const contexts = new Set();
  const mainParameters = new Set();
  const declared = (node) => {
    if (!node || !ts.isIdentifier(node)) return undefined;
    const symbol = ts.isShorthandPropertyAssignment(node.parent)
      ? checker.getShorthandAssignmentValueSymbol(node.parent)
      : checker.getSymbolAtLocation(node);
    return symbol?.declarations?.[0];
  };
  const imported = (node) => {
    const declaration = declared(node);
    return declaration && (ts.isImportSpecifier(declaration) || ts.isImportClause(declaration)) ? bindings.get(node.text) : undefined;
  };
  const framework = (node, name) => {
    const binding = imported(node);
    return Boolean(binding?.external?.startsWith('@typicalday/owenbound') && !binding.typeOnly && binding.name === name);
  };
  const globalName = (node, name) => ts.isIdentifier(node) && node.text === name && !declared(node);
  const cliArgs = (node) => ts.isPropertyAccessExpression(node) && globalName(node.expression, 'process') && node.name.text === 'argv';
  const catchVariable = (node) => {
    const entry = declared(node);
    return entry && ts.isVariableDeclaration(entry) && ts.isCatchClause(entry.parent);
  };
  const isExportedStatement = (statement) => Boolean(statement.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword));
  const isFunctionValue = (node) => Boolean(node && (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) && !node.asteriskToken);

  function extractWorkerFetch(node) {
    node = stripped(node);
    if (!node || !ts.isObjectLiteralExpression(node) || node.properties.length !== 1) return undefined;
    const [property] = node.properties;
    let fn;
    if (ts.isMethodDeclaration(property) && simpleProperty(property.name) && property.name.text === 'fetch' &&
        !property.asteriskToken && property.body) {
      fn = property;
    } else if (ts.isPropertyAssignment(property) && simpleProperty(property.name) && property.name.text === 'fetch') {
      const value = stripped(property.initializer);
      if (isFunctionValue(value)) fn = value;
    }
    if (!fn || fn.parameters.length < 1 || fn.parameters.length > 3 ||
        !fn.parameters.every((parameter) => ts.isIdentifier(parameter.name))) return undefined;
    return fn;
  }

  function declarationsOf(node) {
    if (ts.isVariableStatement(node)) return node.declarationList.declarations;
    return [];
  }

  for (const statement of parsed.statements) {
    if (ts.isFunctionDeclaration(statement)) {
      if (isExportedStatement(statement)) {
        wrappers.add(statement);
        wrapperFns.set(statement, statement);
      } else {
        mains.add(statement);
        candidateWrappers.set(statement, statement);
      }
    }
    if (ts.isVariableStatement(statement) && (statement.declarationList.flags & ts.NodeFlags.Const)) {
      const exported = isExportedStatement(statement);
      for (const declaration of declarationsOf(statement)) {
        const initializer = stripped(declaration.initializer);
        const binding = initializer && ts.isNewExpression(initializer) && imported(initializer.expression);
        if (binding?.external === 'hono' && binding.name === 'Hono' && !binding.typeOnly && !initializer.arguments?.length) {
          appBindings.add(declaration);
          continue;
        }
        const workerFetch = extractWorkerFetch(initializer);
        if (workerFetch && ts.isIdentifier(declaration.name)) {
          if (exported) {
            workerBindings.add(declaration);
            workerHandlers.add(workerFetch);
            workerRequests.add(workerFetch.parameters[0]);
          } else {
            candidateWorkers.set(declaration, workerFetch);
          }
          continue;
        }
        if (ts.isIdentifier(declaration.name) && isFunctionValue(initializer)) {
          if (exported) {
            wrappers.add(declaration);
            wrapperFns.set(declaration, initializer);
          } else {
            candidateWrappers.set(declaration, initializer);
          }
        }
      }
    }
  }

  function promoteDefaultWrapper(node) {
    node = stripped(node);
    if (!node) return false;
    if (ts.isIdentifier(node)) {
      const entry = declared(node);
      if (wrappers.has(entry)) return true;
      if (candidateWrappers.has(entry)) {
        wrappers.add(entry);
        wrapperFns.set(entry, candidateWrappers.get(entry));
        mains.delete(entry);
        return true;
      }
      return false;
    }
    if (ts.isObjectLiteralExpression(node) && node.properties.length > 0) {
      const targets = [];
      for (const property of node.properties) {
        if (ts.isShorthandPropertyAssignment(property) && simpleProperty(property.name) && !property.objectAssignmentInitializer) {
          const entry = checker.getShorthandAssignmentValueSymbol(property)?.declarations?.[0];
          if (!wrappers.has(entry) && !candidateWrappers.has(entry)) return false;
          targets.push(entry);
        } else if (ts.isPropertyAssignment(property) && simpleProperty(property.name) && ts.isIdentifier(stripped(property.initializer))) {
          const entry = declared(stripped(property.initializer));
          if (!wrappers.has(entry) && !candidateWrappers.has(entry)) return false;
          targets.push(entry);
        } else {
          return false;
        }
      }
      for (const entry of targets) {
        if (candidateWrappers.has(entry) && !wrappers.has(entry)) {
          wrappers.add(entry);
          wrapperFns.set(entry, candidateWrappers.get(entry));
          mains.delete(entry);
        }
      }
      return true;
    }
    return false;
  }

  const defaultExportedObjects = new Set();
  for (const statement of parsed.statements) {
    if (!ts.isExportAssignment(statement) || statement.isExportEquals) continue;
    const expr = stripped(statement.expression);
    const workerFetch = extractWorkerFetch(expr);
    if (workerFetch) {
      workerHandlers.add(workerFetch);
      workerRequests.add(workerFetch.parameters[0]);
      defaultExportedObjects.add(statement);
    } else if (candidateWorkers.has(declared(expr))) {
      const target = declared(expr);
      const targetFetch = candidateWorkers.get(target);
      workerBindings.add(target);
      workerHandlers.add(targetFetch);
      workerRequests.add(targetFetch.parameters[0]);
      defaultExportedObjects.add(statement);
    } else if (workerBindings.has(declared(expr)) || appBindings.has(declared(expr)) || promoteDefaultWrapper(expr)) {
      defaultExportedObjects.add(statement);
    }
  }

  function transport(node) {
    if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return false;
    const { expression, name } = node.expression;
    const [route, handler] = node.arguments;
    return appBindings.has(declared(expression)) && transports.has(name.text) &&
      node.arguments.length === 2 && ts.isStringLiteral(route) && ts.isArrowFunction(handler) &&
      handler.parameters.length === 1 && ts.isIdentifier(handler.parameters[0].name);
  }

  function cliEntry(node) {
    if (!ts.isBinaryExpression(node) || node.operatorToken.kind !== ts.SyntaxKind.EqualsToken ||
        !ts.isPropertyAccessExpression(node.left) || !globalName(node.left.expression, 'process') ||
        node.left.name.text !== 'exitCode') return false;
    const call = stripped(node.right);
    if (!call || !ts.isCallExpression(call) || call.arguments.length !== 1 || !mains.has(declared(call.expression))) return false;
    const slice = call.arguments[0];
    if (!ts.isCallExpression(slice) || !ts.isPropertyAccessExpression(slice.expression) ||
        !cliArgs(slice.expression.expression) || slice.expression.name.text !== 'slice' ||
        slice.arguments.length !== 1 || !ts.isNumericLiteral(slice.arguments[0]) || slice.arguments[0].text !== '2') return false;
    const main = declared(call.expression);
    if (main.parameters.length !== 1 || !ts.isIdentifier(main.parameters[0].name)) return false;
    mainParameters.add(main.parameters[0]);
    return true;
  }

  for (const statement of parsed.statements) {
    if (!ts.isExpressionStatement(statement)) continue;
    if (transport(statement.expression)) {
      decorators.add(statement.expression.arguments[1]);
      contexts.add(statement.expression.arguments[1].parameters[0]);
    } else if (cliEntry(statement.expression)) {
      if (module.cliEntry) finding(statement, 'Use one CLI entry point per adapter.');
      module.cliEntry = true;
    } else {
      finding(statement, 'Use an explicit HTTP route or CLI entry point at adapter module scope.');
    }
  }

  function bodyOfRequest(node) {
    return ts.isPropertyAccessExpression(node) && node.name.text === 'req' && contexts.has(declared(node.expression));
  }

  function workflowCall(node) {
    if (!ts.isCallExpression(node)) return false;
    if (framework(node.expression, 'runWorkflow')) {
      const [graph, options] = node.arguments;
      const binding = graph && imported(graph);
      return node.arguments.length === 2 && modules.get(binding?.file)?.role === 'workflow' &&
        !binding.typeOnly && ts.isObjectLiteralExpression(options) && values(options);
    }
    if (framework(node.expression, 'describeWorkflow')) {
      const [graph] = node.arguments;
      const binding = graph && imported(graph);
      return node.arguments.length === 1 && modules.get(binding?.file)?.role === 'workflow' && !binding.typeOnly;
    }
    const binding = imported(node.expression);
    if (binding && !binding.typeOnly && modules.get(binding.file)?.role === 'adapter' ||
        wrappers.has(declared(node.expression))) return node.arguments.every(values);
    return false;
  }

  const assignedValues = new Map();
  function collectAssignments(node) {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(node.left)) {
      const target = declared(node.left);
      if (target && ts.isVariableDeclaration(target) && !target.initializer) {
        if (!assignedValues.has(target)) assignedValues.set(target, []);
        assignedValues.get(target).push(stripped(node.right));
      }
    }
    ts.forEachChild(node, collectAssignments);
  }
  collectAssignments(parsed);

  function output(node, seen = new Set()) {
    node = stripped(node);
    if (!node || seen.has(node)) return false;
    seen.add(node);
    if (workflowCall(node)) return true;
    if (ts.isPropertyAccessExpression(node)) return simpleProperty(node.name) && output(node.expression, seen);
    if (ts.isObjectLiteralExpression(node) && node.properties.length > 0) {
      return node.properties.every((property) =>
        ts.isPropertyAssignment(property) && simpleProperty(property.name) && output(property.initializer, new Set(seen)) ||
        ts.isShorthandPropertyAssignment(property) && simpleProperty(property.name) && !property.objectAssignmentInitializer &&
        output(property.name, new Set(seen)));
    }
    const declaration = declared(node);
    if (!declaration) return false;
    if (ts.isVariableDeclaration(declaration)) {
      if (declaration.initializer) return output(declaration.initializer, seen);
      const writes = assignedValues.get(declaration);
      return Boolean(writes && writes.length > 0 && writes.every((value) => output(value, new Set(seen))));
    }
    if (ts.isBindingElement(declaration) && ts.isVariableDeclaration(declaration.parent.parent)) {
      return output(declaration.parent.parent.initializer, seen);
    }
    return false;
  }

  function isRequestUrl(node) {
    node = stripped(node);
    return Boolean(node && ts.isNewExpression(node) && globalName(node.expression, 'URL') &&
      node.arguments?.length === 1 && ts.isPropertyAccessExpression(node.arguments[0]) &&
      node.arguments[0].name.text === 'url' && workerRequests.has(declared(node.arguments[0].expression)));
  }

  function isRequestMethod(node) {
    node = stripped(node);
    if (!node) return false;
    if (ts.isPropertyAccessExpression(node)) {
      return node.name.text === 'method' && workerRequests.has(declared(node.expression));
    }
    const entry = declared(node);
    if (!entry || !ts.isBindingElement(entry) || !ts.isObjectBindingPattern(entry.parent) ||
        !ts.isVariableDeclaration(entry.parent.parent)) return false;
    const key = entry.propertyName ?? entry.name;
    return (ts.isIdentifier(key) || ts.isStringLiteral(key)) && key.text === 'method' &&
      workerRequests.has(declared(entry.parent.parent.initializer));
  }

  function isRequestPathname(node) {
    node = stripped(node);
    if (!node) return false;
    if (ts.isPropertyAccessExpression(node) && node.name.text === 'pathname') {
      if (isRequestUrl(node.expression)) return true;
      const entry = declared(node.expression);
      return Boolean(entry && ts.isVariableDeclaration(entry) && (entry.parent.flags & ts.NodeFlags.Const) &&
        isRequestUrl(entry.initializer));
    }
    const entry = declared(node);
    if (!entry || !ts.isBindingElement(entry) || !ts.isObjectBindingPattern(entry.parent) ||
        !ts.isVariableDeclaration(entry.parent.parent)) return false;
    const key = entry.propertyName ?? entry.name;
    return (ts.isIdentifier(key) || ts.isStringLiteral(key)) && key.text === 'pathname' &&
      isRequestUrl(entry.parent.parent.initializer);
  }

  function ingressArgument(node) {
    if (mainParameters.has(declared(node))) return true;
    const entry = declared(node);
    return Boolean(entry && ts.isBindingElement(entry) && ts.isArrayBindingPattern(entry.parent) &&
      ts.isVariableDeclaration(entry.parent.parent) && mainParameters.has(declared(entry.parent.parent.initializer)));
  }

  function condition(node) {
    node = stripped(node);
    if (!node) return false;
    if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) return condition(node.operand);
    if (!ts.isBinaryExpression(node)) return false;
    const { left, right, operatorToken } = node;
    if (operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || operatorToken.kind === ts.SyntaxKind.BarBarToken) {
      return condition(left) && condition(right);
    }
    if (operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword) {
      return catchVariable(left) && framework(right, 'WorkflowRunError');
    }
    if (![ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken].includes(operatorToken.kind)) return false;
    if (ts.isPropertyAccessExpression(left) && left.name.text === 'length' && mainParameters.has(declared(left.expression))) {
      return ts.isNumericLiteral(right);
    }
    if (ts.isPropertyAccessExpression(left) && left.name.text === 'phase' && catchVariable(left.expression)) {
      return ts.isStringLiteral(right) && ['input', 'aborted'].includes(right.text);
    }
    if (isRequestMethod(left)) {
      return ts.isStringLiteral(right) && httpMethods.has(right.text);
    }
    if (isRequestPathname(left)) {
      return ts.isStringLiteral(right) && right.text.startsWith('/');
    }
    return ingressArgument(left) && globalName(right, 'undefined');
  }

  function isOptionalSignalParameter(parameter) {
    return Boolean(parameter && ts.isParameter(parameter) && parameter.questionToken && parameter.type &&
      ts.isTypeReferenceNode(parameter.type) && ts.isIdentifier(parameter.type.typeName) &&
      parameter.type.typeName.text === 'AbortSignal');
  }

  function isSingleSignalObject(node, parameter) {
    node = stripped(node);
    if (!node || !ts.isObjectLiteralExpression(node) || node.properties.length !== 1) return false;
    const [property] = node.properties;
    return ts.isShorthandPropertyAssignment(property) && property.name.text === 'signal' &&
      checker.getShorthandAssignmentValueSymbol(property)?.declarations?.includes(parameter);
  }

  function isEmptyObject(node) {
    node = stripped(node);
    return Boolean(node && ts.isObjectLiteralExpression(node) && node.properties.length === 0);
  }

  function optionalSpread(node) {
    node = stripped(node);
    if (!node) return false;
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
      const parameter = declared(node.left);
      return isOptionalSignalParameter(parameter) && isSingleSignalObject(node.right, parameter);
    }
    if (!ts.isConditionalExpression(node) || !ts.isBinaryExpression(node.condition) ||
        !globalName(node.condition.right, 'undefined')) return false;
    const { operatorToken, left } = node.condition;
    if (![ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken].includes(operatorToken.kind)) {
      return false;
    }
    const parameter = declared(left);
    if (!parameter || !ts.isParameter(parameter) || !parameter.questionToken) return false;
    const [emptyBranch, valueBranch] = operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
      ? [node.whenTrue, node.whenFalse] : [node.whenFalse, node.whenTrue];
    if (!isEmptyObject(emptyBranch)) return false;
    if (isOptionalSignalParameter(parameter) && isSingleSignalObject(valueBranch, parameter)) return true;
    const value = stripped(valueBranch);
    return Boolean(ts.isIdentifier(value) && declared(value) === parameter);
  }

  function status(node) {
    node = stripped(node);
    return ts.isNumericLiteral(node) || ts.isConditionalExpression(node) && output(node.condition) &&
      ts.isNumericLiteral(stripped(node.whenTrue)) && ts.isNumericLiteral(stripped(node.whenFalse));
  }

  function staticHeaders(node) {
    node = stripped(node);
    return Boolean(node && ts.isObjectLiteralExpression(node) &&
      node.properties.every((property) => ts.isPropertyAssignment(property) && simpleProperty(property.name) &&
        ts.isStringLiteral(stripped(property.initializer))));
  }

  function responseInit(node) {
    node = stripped(node);
    if (!node || !ts.isObjectLiteralExpression(node)) return false;
    const seen = new Set();
    for (const property of node.properties) {
      if (!ts.isPropertyAssignment(property) || !simpleProperty(property.name) || seen.has(property.name.text)) return false;
      const key = property.name.text;
      seen.add(key);
      if (key === 'status' && status(property.initializer)) continue;
      if (key === 'headers' && staticHeaders(property.initializer)) continue;
      return false;
    }
    return true;
  }

  function isWorkerResponseConstructor(node) {
    node = stripped(node);
    if (!node || !ts.isNewExpression(node) || !globalName(node.expression, 'Response') ||
        !node.arguments || node.arguments.length < 1 || node.arguments.length > 2) return false;
    const [body, init] = node.arguments;
    return values(body) && (!init || responseInit(init));
  }

  function transportCall(node) {
    if (!ts.isPropertyAccessExpression(node.expression)) return false;
    const { expression, name } = node.expression;
    if (globalName(expression, 'JSON') && ['parse', 'stringify'].includes(name.text)) {
      return node.arguments.length === 1 && values(node.arguments[0]);
    }
    if (globalName(expression, 'console') && ['log', 'error'].includes(name.text)) {
      return node.arguments.length === 1 && values(node.arguments[0]);
    }
    if (globalName(expression, 'Response') && name.text === 'json') {
      const [body, init] = node.arguments;
      return node.arguments.length >= 1 && node.arguments.length <= 2 &&
        values(body) && (!init || responseInit(init));
    }
    if (['json', 'text'].includes(name.text) && workerRequests.has(declared(expression))) {
      return node.arguments.length === 0;
    }
    if (name.text === 'json' && bodyOfRequest(expression)) return node.arguments.length === 0;
    if (name.text === 'json' && contexts.has(declared(expression))) {
      const [body, responseStatus] = node.arguments;
      return node.arguments.length >= 1 && node.arguments.length <= 2 &&
        values(body) && (!responseStatus || status(responseStatus));
    }
    return false;
  }

  function values(node) {
    node = stripped(node);
    if (!node) return false;
    if (literal(node)) return true;
    if (ts.isIdentifier(node)) {
      const binding = imported(node);
      if (binding) return false;
      return globalName(node, 'undefined') || Boolean(declared(node));
    }
    if (ts.isPropertyAccessExpression(node)) return simpleProperty(node.name) && values(node.expression);
    if (ts.isObjectLiteralExpression(node)) {
      return node.properties.every((property) =>
        ts.isPropertyAssignment(property) && simpleProperty(property.name) && values(property.initializer) ||
        ts.isShorthandPropertyAssignment(property) && simpleProperty(property.name) && !property.objectAssignmentInitializer &&
          Boolean(checker.getShorthandAssignmentValueSymbol(property)?.declarations?.[0]) && !imported(property.name) ||
        ts.isSpreadAssignment(property) && (ts.isIdentifier(property.expression) && values(property.expression) || optionalSpread(property.expression)));
    }
    if (ts.isArrayLiteralExpression(node)) return node.elements.every(values);
    if (ts.isNewExpression(node)) return isRequestUrl(node) || isWorkerResponseConstructor(node);
    if (ts.isCallExpression(node)) return workflowCall(node) || transportCall(node);
    return false;
  }

  function statementInBody(node, wrapper) {
    if (ts.isBlock(node)) return node.statements.every((statement) => statementInBody(statement, wrapper));
    if (ts.isVariableStatement(node)) {
      return node.declarationList.declarations.every((declaration) => !declaration.initializer || values(declaration.initializer));
    }
    if (ts.isReturnStatement(node)) {
      return Boolean(node.expression && (wrapper ? output(node.expression) : values(node.expression) || status(node.expression)));
    }
    if (ts.isThrowStatement(node)) return Boolean(catchVariable(node.expression));
    if (ts.isIfStatement(node)) return condition(node.expression) && statementInBody(node.thenStatement, wrapper) &&
      (!node.elseStatement || statementInBody(node.elseStatement, wrapper));
    if (ts.isTryStatement(node)) return statementInBody(node.tryBlock, wrapper) &&
      (!node.catchClause || statementInBody(node.catchClause.block, wrapper)) && !node.finallyBlock;
    if (!ts.isExpressionStatement(node)) return false;
    const expression = stripped(node.expression);
    if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(expression.left)) {
      const target = declared(expression.left);
      const value = stripped(expression.right);
      return Boolean(target && ts.isVariableDeclaration(target) && !target.initializer &&
        ts.isCallExpression(value) && (workflowCall(value) || transportCall(value)));
    }
    return ts.isCallExpression(expression) && transportCall(expression);
  }

  function checkWrapperBody(fn) {
    if (ts.isBlock(fn.body)) {
      for (const child of fn.body.statements) {
        if (!statementInBody(child, true)) finding(child, 'Use transport operations and forward workflow inputs and outputs in an adapter.');
      }
    } else if (!output(fn.body)) {
      finding(fn.body, 'Use transport operations and forward workflow inputs and outputs in an adapter.');
    }
  }

  for (const statement of parsed.statements) {
    if (ts.isImportDeclaration(statement) || ts.isExpressionStatement(statement) ||
        ts.isTypeAliasDeclaration(statement) || ts.isInterfaceDeclaration(statement)) continue;
    if (ts.isVariableStatement(statement) && statement.declarationList.flags & ts.NodeFlags.Const &&
        statement.declarationList.declarations.every((declaration) =>
          ts.isIdentifier(declaration.name) && (appBindings.has(declaration) || workerBindings.has(declaration) ||
            wrappers.has(declaration) || staticData(declaration.initializer)) &&
          (appBindings.has(declaration) || workerBindings.has(declaration) || wrappers.has(declaration) ||
            !isExportedStatement(statement)))) {
      for (const declaration of statement.declarationList.declarations) {
        if (wrappers.has(declaration)) checkWrapperBody(wrapperFns.get(declaration));
      }
      continue;
    }
    if (defaultExportedObjects.has(statement)) continue;
    if (ts.isFunctionDeclaration(statement) && statement.body && statement.name && !statement.asteriskToken &&
        (wrappers.has(statement) || statement.parameters.length === 1 && mainParameters.has(statement.parameters[0]))) {
      for (const child of statement.body.statements) {
        if (!statementInBody(child, wrappers.has(statement))) finding(child, 'Use transport operations and forward workflow inputs and outputs in an adapter.');
      }
      continue;
    }
    finding(statement, 'Use a workflow adapter, explicit transport entry point, or static ingress data.');
  }

  for (const handler of [...decorators, ...workerHandlers]) {
    if (!ts.isBlock(handler.body)) finding(handler, 'Use an explicit transport route body.');
    else for (const statement of handler.body.statements) {
      if (!statementInBody(statement, false)) finding(statement, 'Use transport operations and forward workflow inputs and outputs in a route.');
    }
  }

  function visit(node) {
    if (ts.isIdentifier(node) && ambient.has(node.text) &&
        (ts.isVariableDeclaration(node.parent) && node.parent.name === node ||
          ts.isParameter(node.parent) && node.parent.name === node ||
          ts.isBindingElement(node.parent) && node.parent.name === node ||
          ts.isFunctionDeclaration(node.parent) && node.parent.name === node)) {
      finding(node, 'Do not shadow the transport intrinsics in an adapter.');
    }
    if (ts.isParameter(node) && (node.initializer || !ts.isIdentifier(node.name))) {
      finding(node, 'Use named adapter parameters without executable defaults.');
    }
    if (ts.isBindingElement(node) && node.initializer || ts.isComputedPropertyName(node)) {
      finding(node, 'Use explicit adapter bindings without executable defaults or computed keys.');
    }
    ts.forEachChild(node, visit);
  }
  visit(parsed);
}
