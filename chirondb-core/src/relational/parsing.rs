//! One span-preserving token stream for relational parsing and its controls.
//! Token/AST allocation admission is separate from avoiding duplicate ownership.
use super::{
    InteractiveControl, ParsedRelationalStatement, Result, SetConstraintsStatement,
    SetConstraintsTarget, invalid, is_aggregate_name, normalize_ident, unsupported,
};
use sqlparser::{
    ast::{
        CaseWhen, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, Value, Visit, VisitMut,
        Visitor, VisitorMut, helpers::attached_token::AttachedToken,
    },
    dialect::PostgreSqlDialect,
    keywords::Keyword,
    parser::{Parser, ParserError},
    tokenizer::{Token, TokenWithSpan, Tokenizer},
};
use std::ops::ControlFlow;

// The upstream recursion limit bounds recursive descent, but not a flat
// infix chain's left-deep AST. Stop expansion while the owned tree is still
// small enough to walk and drop, including on a refused statement.
mod bounded_dialect {
    use super::{PostgreSqlDialect, infix_depth_guard};
    sqlparser::derive_dialect!(
        BoundedPostgreSqlDialect,
        PostgreSqlDialect,
        preserve_type_id = true,
        overrides = { parse_infix = infix_depth_guard(_expr) }
    );
}
use bounded_dialect::BoundedPostgreSqlDialect;

const MAX_EXPRESSION_DEPTH: usize = 32;
/// sqlparser builds a set-operation chain in a loop, without its recursion
/// limit, and the tree is walked and dropped recursively. So they are counted
/// before parsing.
const MAX_SET_OPERATIONS: usize = 32;
struct ExpressionDepth {
    depth: usize,
}
impl Visitor for ExpressionDepth {
    type Break = ();
    fn pre_visit_expr(&mut self, _expr: &Expr) -> ControlFlow<()> {
        if self.depth == MAX_EXPRESSION_DEPTH {
            return ControlFlow::Break(());
        }
        self.depth += 1;
        ControlFlow::Continue(())
    }
    fn post_visit_expr(&mut self, _expr: &Expr) -> ControlFlow<()> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }
}

fn infix_depth_guard(expr: &Expr) -> Option<std::result::Result<Expr, ParserError>> {
    expr.visit(&mut ExpressionDepth { depth: 0 })
        .is_break()
        .then(|| {
            Err(ParserError::ParserError(
                "SQL expression depth limit exceeded".into(),
            ))
        })
}

fn tokenize(sql: &str) -> Result<Vec<TokenWithSpan>> {
    Tokenizer::new(&PostgreSqlDialect {}, sql)
        .tokenize_with_location()
        .map_err(|error| invalid(format!("SQL tokenize error: {error}")))
}

/// Longest statement text the per-thread parse memo keeps.
const PARSE_MEMO_MAX_SQL: usize = 4 * 1024;

thread_local! {
    /// The last statement this thread parsed. One request classifies,
    /// authorizes and executes the same text, and parsing is a pure function
    /// of it, so those parses after the first become a clone.
    static PARSE_MEMO: std::cell::RefCell<Option<(String, ParsedRelationalStatement)>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn parse_relational_statement(sql: &str) -> Result<ParsedRelationalStatement> {
    // [1] Reuse this thread's last successful parse of the same text.
    if let Some(parsed) = PARSE_MEMO.with(|memo| {
        memo.borrow()
            .as_ref()
            .filter(|(text, _)| text == sql)
            .map(|(_, parsed)| parsed.clone())
    }) {
        return Ok(parsed);
    }
    // [2] Parse, and remember only successes of bounded size.
    let parsed = parse_relational_statement_uncached(sql)?;
    if sql.len() <= PARSE_MEMO_MAX_SQL {
        PARSE_MEMO.with(|memo| *memo.borrow_mut() = Some((sql.to_owned(), parsed.clone())));
    }
    Ok(parsed)
}

fn parse_relational_statement_uncached(sql: &str) -> Result<ParsedRelationalStatement> {
    let mut tokens = tokenize(sql)?;
    // Refuse these forms before constructing unbounded left-deep set-operation
    // or postfix array ASTs.
    let mut unions = 0;
    let mut has_filter = false;
    for token in &tokens {
        match &token.token {
            Token::LBracket => {
                return Err(unsupported(
                    "SQL array expressions are outside relational v1",
                ));
            }
            Token::Word(word) => match word.keyword {
                Keyword::INTERSECT | Keyword::EXCEPT => {
                    return Err(unsupported(
                        "set operations other than UNION and UNION ALL are outside relational v1",
                    ));
                }
                Keyword::UNION => unions += 1,
                Keyword::FILTER => has_filter = true,
                _ => {}
            },
            _ => {}
        }
    }
    if unions > MAX_SET_OPERATIONS {
        return Err(unsupported(format!(
            "a statement has at most {MAX_SET_OPERATIONS} UNION or UNION ALL"
        )));
    }
    let mut significant = tokens
        .iter()
        .map(|token| &token.token)
        .filter(|token| !matches!(token, Token::Whitespace(_)));
    let set_constraints = significant
        .next()
        .is_some_and(|token| token_word_eq(token, "set"))
        && significant
            .next()
            .is_some_and(|token| token_word_eq(token, "constraints"));
    if set_constraints {
        tokens.retain(|token| !matches!(token.token, Token::Whitespace(_)));
        return parse_set_constraints_tokens(&tokens)
            .map(ParsedRelationalStatement::SetConstraints);
    }
    // Keep whitespace and original locations for the upstream grammar. Move
    // this buffer into Parser instead of tokenizing SQL again while retaining
    // the first buffer. Defaults match Parser::parse_sql (including unescape).
    let dialect = BoundedPostgreSqlDialect::new();
    let mut parser = Parser::new(&dialect).with_tokens_with_locations(tokens);
    while parser.consume_token(&Token::SemiColon) {}
    if matches!(parser.peek_token_ref().token, Token::EOF) {
        return Err(invalid(
            "each SQL statement entry must contain exactly one statement",
        ));
    }
    let parse_error = |error| invalid(format!("SQL parse error: {error}"));
    let mut statement = parser.parse_statement().map_err(parse_error)?;
    if has_filter {
        let _ = VisitMut::visit(&mut statement, &mut FilterToCase);
    }
    if statement
        .visit(&mut ExpressionDepth { depth: 0 })
        .is_break()
    {
        return Err(invalid("SQL expression depth limit exceeded"));
    }
    let mut delimiter = false;
    while parser.consume_token(&Token::SemiColon) {
        delimiter = true;
    }
    if !matches!(parser.peek_token_ref().token, Token::EOF) {
        if delimiter {
            return Err(invalid(
                "each SQL statement entry must contain exactly one statement",
            ));
        }
        // parse_statements is also a block parser: it can stop at END while
        // leaving input unread. A native request must consume the entire entry.
        return parser
            .expected_ref("end of statement", parser.peek_token_ref())
            .map_err(parse_error);
    }
    drop(parser);
    Ok(ParsedRelationalStatement::Sql(Box::new(statement)))
}

/// `SUM(x) FILTER (WHERE c)` becomes `SUM(CASE WHEN c THEN x END)`, which reads
/// the same rows because every aggregate here skips NULL. It runs before any
/// authorization, so the condition is checked like every other argument.
struct FilterToCase;

impl VisitorMut for FilterToCase {
    type Break = ();

    fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
        let aggregate = is_aggregate_name(expression);
        if let Expr::Function(function) = expression
            && aggregate
            && let FunctionArguments::List(arguments) = &mut function.args
            && let [FunctionArg::Unnamed(argument)] = arguments.args.as_mut_slice()
            && let Some(condition) = function.filter.take()
        {
            // COUNT(*) counts rows, so any value stands for one.
            if !matches!(argument, FunctionArgExpr::Expr(_)) {
                *argument = FunctionArgExpr::Expr(Expr::value(Value::Number("1".into(), false)));
            }
            let value = match (function.within_group.first_mut(), argument) {
                (Some(order), _) => &mut order.expr,
                (None, FunctionArgExpr::Expr(value)) => value,
                (None, _) => return ControlFlow::Continue(()),
            };
            *value = Expr::Case {
                case_token: AttachedToken::empty(),
                end_token: AttachedToken::empty(),
                operand: None,
                conditions: vec![CaseWhen {
                    condition: *condition,
                    result: value.clone(),
                }],
                else_result: None,
            };
        }
        ControlFlow::Continue(())
    }
}

fn parse_set_constraints_tokens(tokens: &[TokenWithSpan]) -> Result<SetConstraintsStatement> {
    let mut tokens = tokens;
    if matches!(
        tokens.last().map(|token| &token.token),
        Some(Token::SemiColon)
    ) {
        tokens = &tokens[..tokens.len() - 1];
    }
    if tokens.len() < 4 {
        return Err(invalid(
            "SET CONSTRAINTS requires ALL or constraint names and IMMEDIATE or DEFERRED",
        ));
    }
    let deferred = if token_word_eq(&tokens.last().expect("length checked").token, "deferred") {
        true
    } else if token_word_eq(&tokens.last().expect("length checked").token, "immediate") {
        false
    } else {
        return Err(invalid(
            "SET CONSTRAINTS must end with IMMEDIATE or DEFERRED",
        ));
    };
    let body = &tokens[2..tokens.len() - 1];
    let target = if body.len() == 1 && token_word_eq(&body[0].token, "all") {
        SetConstraintsTarget::All
    } else {
        let mut names = Vec::new();
        let mut expect_name = true;
        for token in body {
            let token = &token.token;
            if expect_name {
                let Token::Word(word) = token else {
                    return Err(invalid("SET CONSTRAINTS expects a constraint name"));
                };
                names.push(normalize_ident(&word.value));
            } else if !matches!(token, Token::Comma) {
                return Err(invalid("SET CONSTRAINTS names must be comma separated"));
            }
            expect_name = !expect_name;
        }
        if names.is_empty() || expect_name {
            return Err(invalid("SET CONSTRAINTS has an incomplete constraint list"));
        }
        SetConstraintsTarget::Names(names)
    };
    Ok(SetConstraintsStatement { target, deferred })
}

fn token_word_eq(token: &Token, expected: &str) -> bool {
    matches!(token, Token::Word(word) if word.value.eq_ignore_ascii_case(expected))
}

pub(super) fn parse_interactive_control(sql: &str) -> Result<Option<InteractiveControl>> {
    // Every control form starts with one of these words, so text that
    // contains none of them anywhere cannot be one: skip tokenizing it.
    let lower = |word: &str| {
        sql.as_bytes()
            .windows(word.len())
            .any(|window| window.eq_ignore_ascii_case(word.as_bytes()))
    };
    if !lower("savepoint") && !lower("rollback") && !lower("release") {
        return Ok(None);
    }
    let mut tokens = tokenize(sql)?;
    tokens.retain(|token| !matches!(token.token, Token::Whitespace(_)));
    if matches!(
        tokens.last().map(|token| &token.token),
        Some(Token::SemiColon)
    ) {
        tokens.pop();
    }
    let name = |token: &TokenWithSpan| match &token.token {
        Token::Word(word) => Ok(normalize_ident(&word.value)),
        _ => Err(invalid("savepoint name must be an identifier")),
    };
    match tokens.as_slice() {
        [savepoint, value] if token_word_eq(&savepoint.token, "savepoint") => {
            Ok(Some(InteractiveControl::Savepoint(name(value)?)))
        }
        [rollback, to, value]
            if token_word_eq(&rollback.token, "rollback") && token_word_eq(&to.token, "to") =>
        {
            Ok(Some(InteractiveControl::RollbackTo(name(value)?)))
        }
        [rollback, to, savepoint, value]
            if token_word_eq(&rollback.token, "rollback")
                && token_word_eq(&to.token, "to")
                && token_word_eq(&savepoint.token, "savepoint") =>
        {
            Ok(Some(InteractiveControl::RollbackTo(name(value)?)))
        }
        [release, value] if token_word_eq(&release.token, "release") => {
            Ok(Some(InteractiveControl::Release(name(value)?)))
        }
        [release, savepoint, value]
            if token_word_eq(&release.token, "release")
                && token_word_eq(&savepoint.token, "savepoint") =>
        {
            Ok(Some(InteractiveControl::Release(name(value)?)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_memo_returns_the_same_statement_and_never_keeps_failures() {
        let sql = "SELECT id, amount FROM records WHERE id = 7";
        let first = format!("{:?}", parse_relational_statement(sql).unwrap());
        let second = format!("{:?}", parse_relational_statement(sql).unwrap());
        assert_eq!(first, second);
        assert!(
            PARSE_MEMO.with(|memo| memo.borrow().as_ref().is_some_and(|(text, _)| text == sql))
        );
        let broken = "SELECT FROM WHERE (";
        assert!(parse_relational_statement(broken).is_err());
        assert!(parse_relational_statement(broken).is_err());
        assert!(
            PARSE_MEMO.with(|memo| memo.borrow().as_ref().is_some_and(|(text, _)| text == sql))
        );
        // Different text is parsed, not served from the memo.
        assert_ne!(
            format!("{:?}", parse_relational_statement("SELECT 2").unwrap()),
            first
        );
    }

    #[test]
    fn a_union_is_bounded_before_its_tree_is_built() {
        let chain = |unions| format!("SELECT 1{}", " UNION ALL SELECT 1".repeat(unions));
        assert!(parse_relational_statement(&chain(MAX_SET_OPERATIONS)).is_ok());
        for sql in [
            chain(MAX_SET_OPERATIONS + 1),
            chain(100_000),
            "SELECT 1 INTERSECT SELECT 1".into(),
            "SELECT 1 EXCEPT SELECT 1".into(),
            "SELECT ARRAY[1]".into(),
        ] {
            assert!(parse_relational_statement(&sql).is_err(), "{:.60}", sql);
        }
    }

    #[test]
    fn interactive_control_prefilter_only_skips_text_without_control_words() {
        assert!(
            parse_interactive_control("SELECT id FROM items")
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            parse_interactive_control("/* c */ ReLeAsE SAVEPOINT a").unwrap(),
            Some(InteractiveControl::Release(name)) if name == "a"
        ));
    }

    #[test]
    fn reused_tokens_match_upstream_ast_with_comments_literals_and_locations() {
        let samples = [
            "-- heading\nSELECT id FROM items WHERE id = 1",
            "; /* empty entry */ ; SELECT id FROM items; ; -- tail",
            "SELECT 'SET CONSTRAINTS ALL DEFERRED', 'one''two', E'line\\nnext' FROM items",
            "SELECT $$SAVEPOINT misleading;$$ FROM items",
            "SELECT 'first'\n'second' FROM items",
            "SELECT \"雪\" FROM \"quoted table\" WHERE \"雪\" IS NOT NULL",
            "WITH a AS (SELECT id FROM items) SELECT id FROM a",
            "SELECT id FROM items WHERE id IN (SELECT id FROM others)",
            "CREATE TABLE child (id BIGINT PRIMARY KEY, parent BIGINT REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED)",
            "INSERT INTO items VALUES (1, '/*not comment*/'), (2, '雪') RETURNING id",
            "UPDATE items SET id = id + 1 WHERE id BETWEEN 1 AND 3",
            "SELECT id\nFROM items\nWHERE id = )",
            "SELECT id FROM items WHERE id =",
        ];
        for sql in samples {
            let expected = Parser::parse_sql(&PostgreSqlDialect {}, sql);
            match (parse_relational_statement(sql), expected) {
                (Ok(ParsedRelationalStatement::Sql(actual)), Ok(mut expected)) => {
                    assert_eq!(expected.len(), 1);
                    assert_eq!(*actual, expected.remove(0), "{sql}");
                }
                (Err(actual), Err(expected)) => {
                    assert!(
                        actual.to_string().ends_with(&expected.to_string()),
                        "{sql}: {actual} vs {expected}"
                    );
                }
                (actual, expected) => panic!("{sql}: {actual:?} vs {expected:?}"),
            }
        }
        let error = parse_relational_statement("SELECT id\nFROM items\nWHERE id = )")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Line: 3"), "{error}");
    }

    #[test]
    fn custom_constraints_and_savepoints_ignore_comments_without_reparsing() {
        let ParsedRelationalStatement::SetConstraints(mode) = parse_relational_statement(
            "/* prefix */ SET /* gap */ CONSTRAINTS \"First\", second DEFERRED; -- tail",
        )
        .unwrap() else {
            panic!("constraints")
        };
        assert!(mode.deferred);
        let SetConstraintsTarget::Names(names) = mode.target else {
            panic!("names")
        };
        assert_eq!(names, ["first", "second"]);
        let ParsedRelationalStatement::SetConstraints(mode) =
            parse_relational_statement("SET\nCONSTRAINTS ALL IMMEDIATE /* tail */;").unwrap()
        else {
            panic!("constraints")
        };
        assert!(!mode.deferred);
        assert!(matches!(mode.target, SetConstraintsTarget::All));
        for sql in [
            "SET CONSTRAINTS ALL",
            "SET CONSTRAINTS one, DEFERRED",
            "SET CONSTRAINTS one two DEFERRED",
            "SET CONSTRAINTS ALL DEFERRED; SELECT 1",
        ] {
            assert!(parse_relational_statement(sql).is_err(), "{sql}");
        }
        assert!(
            matches!(parse_interactive_control("-- prefix\n SAVEPOINT \"Anchor\"; /* tail */").unwrap(), Some(InteractiveControl::Savepoint(name)) if name == "anchor")
        );
        for sql in [
            "ROLLBACK TO anchor",
            "ROLLBACK /* gap */ TO SAVEPOINT anchor;",
        ] {
            assert!(
                matches!(parse_interactive_control(sql).unwrap(), Some(InteractiveControl::RollbackTo(name)) if name == "anchor")
            );
        }
        for sql in ["RELEASE anchor", "RELEASE /* gap */ SAVEPOINT anchor;"] {
            assert!(
                matches!(parse_interactive_control(sql).unwrap(), Some(InteractiveControl::Release(name)) if name == "anchor")
            );
        }
        assert!(parse_interactive_control("SAVEPOINT 1").is_err());
        assert!(
            parse_interactive_control("SELECT 'SAVEPOINT anchor' FROM items")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn empty_multiple_and_lexically_invalid_entries_keep_their_rejection_contract() {
        for sql in [
            "",
            "-- empty",
            ";",
            "SELECT id FROM items; DELETE FROM items",
        ] {
            let error = parse_relational_statement(sql).unwrap_err().to_string();
            assert!(error.contains("exactly one statement"), "{sql}: {error}");
        }
        for sql in ["SELECT 'unterminated", "SELECT 1 /* unterminated"] {
            let expected = Tokenizer::new(&PostgreSqlDialect {}, sql)
                .tokenize_with_location()
                .unwrap_err()
                .to_string();
            let actual = parse_relational_statement(sql).unwrap_err().to_string();
            assert!(actual.contains("SQL tokenize error:"));
            assert!(actual.ends_with(&expected), "{actual} vs {expected}");
        }
    }

    #[test]
    fn trailing_block_terminator_cannot_publish_a_statement_prefix() {
        use crate::{
            RelationalEngine, RelationalValue, SqlExecutionRequest, SqlResult, SqlStatementRequest,
            transaction_journal::TransactionJournal,
        };
        let root = tempfile::tempdir().unwrap();
        let engine =
            RelationalEngine::open(root.path(), TransactionJournal::open(root.path()).unwrap())
                .unwrap();
        let request = |sql: &str| SqlExecutionRequest {
            statements: vec![SqlStatementRequest {
                sql: sql.into(),
                parameters: Vec::new(),
            }],
            retry_id: None,
            idempotency_key: None,
        };
        engine
            .execute(request("CREATE TABLE items (id BIGINT PRIMARY KEY)"))
            .unwrap();
        for sql in [
            "INSERT INTO items VALUES (1) END",
            "INSERT INTO items VALUES (2) END DELETE FROM items",
            "INSERT INTO items VALUES (3); INSERT INTO items VALUES (4)",
        ] {
            assert!(
                engine.execute(request(sql)).is_err(),
                "must reject all input: {sql}"
            );
        }
        let response = engine
            .execute(request("SELECT COUNT(*) FROM items"))
            .unwrap()
            .response;
        let SqlResult::Rows { rows, .. } = &response.results[0] else {
            panic!("rows")
        };
        assert_eq!(rows, &vec![vec![RelationalValue::Integer(0)]]);
    }
}
