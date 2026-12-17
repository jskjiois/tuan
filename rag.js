// Полянцев
const knowledge = require('./knowledge.json');
const connectors = new Set('а бы в во вы вас вам для за из и к мне на нам о от по под прежде пожалуйста свой со у эту этот'.split(' '));

function tokenize(text) {
  return [...text.toLowerCase().replaceAll('ё', 'е').matchAll(/[\p{L}\p{N}]+|[.!?\n]/gu)]
    .map(match => match[0]);
}

function compile(phrases = []) {
  return [...new Set(phrases)].map(tokenize).filter(parts => parts.length);
}

const cards = knowledge.map(({ keywords, requires, ...card }) => ({
  card, phrases: compile(keywords), context: compile(requires)
}));

function wordMatches(word, part) {
  return word === part || (part.length >= 3 || part === 'сч') && word?.startsWith(part);
}

function makeIndex(words) {
  const positions = new Map();
  words.forEach((word, index) => {
    const key = word.slice(0, 2);
    if (!positions.has(key)) positions.set(key, []);
    positions.get(key).push(index);
  });
  return positions;
}

function matchPhrase(words, positions, [first, ...rest]) {
  let best = 0;
  for (const start of positions.get(first.slice(0, 2)) || []) {
    if (!wordMatches(words[start], first)) continue;
    let next = start + 1, gaps = 0, count = 1;
    for (const part of rest) {
      while (gaps < 2 && !wordMatches(words[next], part) && connectors.has(words[next])) {
        next++;
        gaps++;
      }
      if (!wordMatches(words[next], part)) break;
      next++;
      count++;
    }
    if (count === rest.length + 1) best = Math.max(best, 2 * count - gaps * 0.5);
  }
  return best;
}

function rankCard(entry, match) {
  if (entry.context.length && !entry.context.some(match)) return 0;
  const scores = entry.phrases.map(match).filter(Boolean).sort((a, b) => b - a);
  if (!scores.length) return 0;
  return scores[0] + Math.min(3, scores.slice(1).reduce((sum, score) => sum + score / 3, 0));
}

function retrieve(text, limit = 3) {
  const words = tokenize(text);
  const positions = makeIndex(words);
  const cache = new Map();
  const match = phrase => {
    const key = phrase.join(' ');
    if (!cache.has(key)) cache.set(key, matchPhrase(words, positions, phrase));
    return cache.get(key);
  };
  return cards.map(entry => ({ card: entry.card, score: rankCard(entry, match) }))
    .filter(hit => hit.score > 0)
    .sort((a, b) => b.score - a.score || a.card.id.localeCompare(b.card.id))
    .slice(0, limit)
    .map(({ card }) => ({ ...card }));
}

module.exports = { retrieve };
