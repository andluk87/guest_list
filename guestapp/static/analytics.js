'use strict';

const plot = document.querySelector('.analytics-plot');
if (plot) {
  const canvas = plot.querySelector('canvas');
  const context = canvas.getContext('2d');
  const tooltip = plot.querySelector('[data-chart-tip]');
  const samples = JSON.parse(document.querySelector('#acl-chart-data').textContent);
  const css = getComputedStyle(canvas);
  const series = [
    {key: 'added', color: css.getPropertyValue('--chart-arrival').trim(), enabled: true},
    {key: 'removed', color: css.getPropertyValue('--chart-departure').trim(), enabled: true},
  ];
  const format = new Intl.NumberFormat('ru-RU');
  const highest = Math.max(1, ...samples.flatMap(sample => [sample.added, sample.removed]));
  const unit = 10 ** Math.floor(Math.log10(Math.max(1, highest / 4)));
  const step = Math.max(1, Math.ceil(highest / (4 * unit)) * unit);
  const ceiling = step * 4;
  let active = null;
  let bounds;

  function draw() {
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width || !height) return;
    const scale = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    context.setTransform(scale, 0, 0, scale, 0, 0);
    context.font = '11px system-ui, sans-serif';
    const left = Math.max(31, context.measureText(format.format(ceiling)).width + 13);
    const top = 14;
    const bottom = height - 31;
    const right = width - 18;
    bounds = {left, right};
    const x = index => left + index / (samples.length - 1) * (right - left);
    const y = value => bottom - value / ceiling * (bottom - top);
    context.textAlign = 'right';
    context.textBaseline = 'middle';
    context.fillStyle = css.getPropertyValue('--chart-label').trim();
    context.strokeStyle = css.getPropertyValue('--chart-grid').trim();
    for (let tick = 0; tick <= 4; tick += 1) {
      const row = y(tick * step);
      context.beginPath();
      context.moveTo(left, row);
      context.lineTo(right, row);
      context.stroke();
      context.fillText(format.format(tick * step), left - 8, row);
    }
    const labelCount = Math.max(2, Math.min(7, Math.floor((right - left) / 48) + 1));
    context.textAlign = 'center';
    for (let label = 0; label < labelCount; label += 1) {
      const index = Math.round(label * (samples.length - 1) / (labelCount - 1));
      context.fillText(samples[index].date, x(index), height - 12);
    }

    for (const [index, item] of series.entries()) {
      if (!item.enabled) continue;
      const points = samples.map((sample, day) => [x(day), y(sample[item.key])]);
      context.beginPath();
      for (const [day, point] of points.entries()) {
        if (day === 0) context.moveTo(...point);
        else context.lineTo(...point);
      }
      const area = new Path2D();
      area.moveTo(left, bottom);
      for (const point of points) area.lineTo(...point);
      area.lineTo(right, bottom);
      area.closePath();
      const shade = context.createLinearGradient(0, top, 0, bottom);
      shade.addColorStop(0, item.color + '45');
      shade.addColorStop(1, item.color + '05');
      context.fillStyle = shade;
      context.fill(area);
      context.strokeStyle = item.color;
      context.lineWidth = 2.4;
      context.lineJoin = 'round';
      context.setLineDash(index ? [4, 3] : []);
      context.stroke();
      context.setLineDash([]);
      context.lineWidth = 1;
    }

    if (active === null) {
      tooltip.hidden = true;
      return;
    }
    const column = x(active);
    context.strokeStyle = css.getPropertyValue('--chart-crossline').trim();
    context.setLineDash([3, 4]);
    context.beginPath();
    context.moveTo(column, top);
    context.lineTo(column, bottom);
    context.stroke();
    context.setLineDash([]);
    for (const item of series) {
      if (!item.enabled) continue;
      context.fillStyle = item.color;
      context.beginPath();
      context.arc(column, y(samples[active][item.key]), 4.5, 0, Math.PI * 2);
      context.fill();
    }
    const sample = samples[active];
    tooltip.textContent = sample.date + ' · +' + format.format(sample.added) + ' / −' + format.format(sample.removed);
    tooltip.hidden = false;
    tooltip.style.left = Math.max(0, Math.min(width - tooltip.offsetWidth, column + 10)) + 'px';
  }

  canvas.addEventListener('pointermove', event => {
    if (!bounds) return;
    const fraction = (event.offsetX - bounds.left) / (bounds.right - bounds.left);
    const next = Math.max(0, Math.min(samples.length - 1, Math.round(fraction * (samples.length - 1))));
    if (next !== active) {
      active = next;
      draw();
    }
  });
  const clear = () => { active = null; draw(); };
  canvas.addEventListener('pointerleave', clear);
  canvas.addEventListener('blur', clear);
  canvas.addEventListener('keydown', event => {
    if (event.key === 'Escape') clear();
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    if (event.key === 'Home') active = 0;
    else if (event.key === 'End') active = samples.length - 1;
    else if (active === null) active = event.key === 'ArrowLeft' ? samples.length - 1 : 0;
    else active = Math.max(0, Math.min(samples.length - 1, active + (event.key === 'ArrowRight' ? 1 : -1)));
    draw();
  });
  document.querySelectorAll('[data-series]').forEach(button => {
    button.addEventListener('click', () => {
      const item = series.find(row => row.key === button.dataset.series);
      item.enabled = !item.enabled;
      button.setAttribute('aria-pressed', String(item.enabled));
      draw();
    });
  });
  new ResizeObserver(draw).observe(plot);
  draw();
}
